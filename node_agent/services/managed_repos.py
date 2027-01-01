"""受控 APT/RPM 源。仅渲染固定目录中的配置，不执行上传内容或 shell。"""
from __future__ import annotations
import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

MAX_FILE = 1024*1024
MAX_FILES = 128
CA_REL = "etc/tenon-node/pki/panel-public-ca.pem"
TERM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}\Z")
SLUG = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")

def _sha(data):return hashlib.sha256(data).hexdigest()

def _term(v):
    if not isinstance(v,str) or not TERM.fullmatch(v):raise ValueError("仓库字段无效")
    return v

def _dir(p:Path, mode=0o755):
    if p==p.parent:return
    if p.is_symlink():raise ValueError("托管目录不是普通目录")
    if not p.exists():
        _dir(p.parent,mode);p.mkdir(mode=mode,exist_ok=True)
    if not p.is_dir():raise ValueError("托管目录不是普通目录")

def _safe(p:Path,base:Path):
    try:relative=p.relative_to(base)
    except ValueError:raise ValueError("配置不属于托管目录") from None
    if ".." in relative.parts or base.resolve()!=base:raise ValueError("配置根目录不可信")
    current=base
    for part in relative.parts:
        current=current/part
        if current.is_symlink():raise ValueError("不处理符号链接")
        if current.exists() and current!=p and (not current.is_dir() or current.stat().st_mode&0o022):
            raise ValueError("配置目录可被其他用户写入")
    if p.exists() and (not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>MAX_FILE or p.stat().st_mode&0o022):
        raise ValueError("不支持的配置文件类型、大小或权限")

def _atomic(p:Path,value:bytes,mode:int):
    _dir(p.parent)
    fd,temp=tempfile.mkstemp(prefix=".tenon-",dir=p.parent)
    try:
        with os.fdopen(fd,"wb") as out:
            os.fchmod(out.fileno(),mode);out.write(value);out.flush();os.fsync(out.fileno())
        os.replace(temp,p)
        parent=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(parent)
        finally:os.close(parent)
    finally:
        if os.path.exists(temp):os.unlink(temp)

def validate(bundle,allowed_origin:str):
    url=urlsplit(bundle.origin)
    if (not allowed_origin or bundle.origin!=allowed_origin.rstrip("/") or url.scheme!="https" or not url.hostname or
        url.path not in ("","/") or url.query or url.fragment or url.username is not None or not bundle.origin.isascii()
        or any(ord(c)<=32 or c in "\\#?" for c in bundle.origin)):raise ValueError("仓库地址与节点登记地址不一致")
    if bundle.format not in ("apt","yum","apk") or not 1<=len(bundle.entries)<=32:raise ValueError("仓库类型或数量无效")
    _term(bundle.arch)
    valid_role={"tenon-session":"task","tenon-node":"node"}.get(bundle.username)
    if valid_role is None or not re.fullmatch(valid_role+r"_[A-Za-z0-9_-]{43}",bundle.password):
        raise ValueError("仓库凭证格式无效")
    seen=set()
    for entry in bundle.entries:
        if not SLUG.fullmatch(entry.slug) or entry.slug in seen:raise ValueError("仓库标识无效")
        seen.add(entry.slug)
        if bundle.format=="apk":
            from .managed_apk import entry_ok
            entry_ok(entry);continue
        key=entry.public_key.strip()
        if (not key.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----\n") or not key.endswith("-----END PGP PUBLIC KEY BLOCK-----")
            or not key.isascii() or len(key)>512*1024 or "PRIVATE KEY" in key):raise ValueError("仓库缺少公钥")
        if bundle.format=="apt":
            if not 1<=len(entry.suites)<=32 or len(entry.components)>32:raise ValueError("套件或组件数量无效")
            for suite in entry.suites:
                if suite not in ("/","./"):_term(suite)
                if suite not in ("/","./") and not entry.components:raise ValueError("套件缺少组件")
            for c in entry.components:_term(c)
        elif bool(entry.releasever)!=bool(entry.basearch):raise ValueError("RPM 分区无效")
        elif entry.releasever:_term(entry.releasever);_term(entry.basearch)

def render(bundle,allowed_origin,root:Path,*,private:Path|None=None):
    validate(bundle,allowed_origin)
    if bundle.format=="apk":
        from .managed_apk import render as render_apk
        return render_apk(bundle,root,private)
    out={};apt=bundle.format=="apt";sources=[];auth=[];rpm=[]
    keys=private/"keys" if private else root/("etc/apt/keyrings" if apt else "etc/pki/rpm-gpg")
    ca=str(root/CA_REL); origin=bundle.origin.rstrip("/")
    for e in bundle.entries:
        key=keys/(("tenon-"+e.slug+".asc") if apt else "RPM-GPG-KEY-tenon-"+e.slug)
        out[key]=((e.public_key.strip()+"\n").encode(),0o644)
        base=origin+"/"+bundle.format+"/"+e.slug+"/"
        if apt:
            auth.append(f"machine {base} login {bundle.username} password {bundle.password}")
            for suite in e.suites:
                comps=" ".join(e.components) if suite not in ("/","./") else ""
                if not private:
                    sources.append(f"Types: deb\nURIs: {base}\nSuites: {suite}\n"+(f"Components: {comps}\n" if comps else "")+f"Architectures: {bundle.arch}\nSigned-By: {key}\n")
                else:sources.append(f"deb [signed-by={key} arch={bundle.arch}] {base} {suite} {comps}".rstrip())
        else:
            if e.releasever:base+=e.releasever+"/"+e.basearch+"/"
            rpm.append(f"[tenon-{e.slug}]\nname=Tenon {e.slug}\nbaseurl={base}\nenabled=1\nsslverify=1\nsslcacert={ca}\nrepo_gpgcheck=1\ngpgcheck={int(e.package_signature_required)}\ngpgkey=file://{key}\nusername={bundle.username}\npassword={bundle.password}\n")
    if apt:
        p=private/"sources.list" if private else root/"etc/apt/sources.list.d/tenon-managed.sources"
        a=private/"auth.conf" if private else root/"etc/apt/auth.conf.d/tenon-managed.conf"
        out[p]=(("\n".join(sources)+"\n").encode(),0o644)
        out[a]=(("\n".join(auth)+"\n").encode(),0o600)
        if not private:
            # 指定面板主机的公共 CA，不改变其他上游全局信任。
            c=root/"etc/apt/apt.conf.d/90tenon-managed"
            out[c]=(f'Acquire::https::{urlsplit(origin).hostname}::CaInfo "{ca}";\n'.encode(),0o644)
    else:
        p=(private/"repos.d" if private else root/"etc/yum.repos.d")/"tenon-managed.repo"
        out[p]=(("\n".join(rpm)).encode(),0o600)
    return out

@contextlib.contextmanager
def ephemeral(bundle,allowed_origin:str,request_id:str,*,root=Path("/")):
    if str(UUID(request_id))!=request_id or not bundle.password.startswith("task_"):raise ValueError("临时源必须属于短期任务")
    path=root/"run/tenon-node/ephemeral-repos"/request_id
    _dir(path.parent,0o700)
    path.mkdir(mode=0o700,exist_ok=False)
    try:
        for file,(data,mode) in render(bundle,allowed_origin,root,private=path).items():
            _safe(file,root);_atomic(file,data,mode)
        if bundle.format=="apt":
            # 单次源切换时不要复用宿主清单、apt-cache 或其他认证目录。
            lists=path/"lists";_dir(lists/"partial",0o700)
            archives=path/"archives";_dir(archives/"partial",0o700)
            args=("-o",f"Dir::Etc::sourcelist={path/'sources.list'}","-o","Dir::Etc::sourceparts=-","-o",
                  f"Dir::Etc::netrc={path/'auth.conf'}","-o","Dir::Etc::netrcparts=-","-o",f"Dir::State::lists={lists}",
                  "-o",f"Dir::Cache::archives={archives}","-o","Dir::Cache::pkgcache=","-o","Dir::Cache::srcpkgcache=","-o",f"Acquire::https::CaInfo={root/CA_REL}")
        elif bundle.format=="apk":
            _dir(path/"cache",0o700)
            args=("--repositories-file",str(path/"repositories"),"--keys-dir",str(path/"keys"),"--cache-dir",str(path/"cache"),"--no-cache")
        else:
            args=(f"--setopt=reposdir={path/'repos.d'}",f"--setopt=cachedir={path/'cache'}",
                f"--setopt=persistdir={path/'persist'}",f"--setopt=sslcacert={root/CA_REL}")
        yield args
    finally:
        shutil.rmtree(path)

def _files(root,fmt):
    if fmt=="apt":
        p=root/"etc/apt/sources.list";d=root/"etc/apt/sources.list.d"
        return ([p] if p.exists() or p.is_symlink() else []) + list(d.glob("*.list"))+list(d.glob("*.sources"))
    if fmt=="apk":
        p=root/"etc/apk/repositories";return ([p] if p.exists() or p.is_symlink() else [])+list((root/"etc/apk/repositories.d").glob("*.list"))
    return list((root/"etc/yum.repos.d").glob("*.repo"))

class Manager:
    """每节点只保留一个原始快照。崩溃时保留 journal；外部并发改动不会被覆盖。"""
    def __init__(self,root:Path=Path("/")):
        self.root=root.resolve();self.state=self.root/"var/lib/tenon-node/os-repos";_dir(self.state,0o700)
        _safe(self.state/"journal.json",self.root)
        if self.state.stat().st_mode&0o077:raise ValueError("快照目录不是私有目录")
    @contextlib.contextmanager
    def locked(self):
        import fcntl
        path=self.state/"state.lock";_safe(path,self.root)
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:fcntl.flock(fd,fcntl.LOCK_EX);yield
        finally:os.close(fd)
    def _read(self):
        p=self.state/"journal.json";_safe(p,self.root)
        return json.loads(p.read_text("utf-8")) if p.exists() else {}
    def _save(self,j):
        b=json.dumps(j,separators=(",",":")).encode()
        if len(b)>MAX_FILE:raise ValueError("源快照清单过大")
        _atomic(self.state/"journal.json",b,0o600)
    def status(self):
        j=self._read();return {"state":j.get("state","unmanaged"),"snapshot_id":j.get("snapshot",""),"revision":j.get("revision",0)}
    def apply(self,bundle,origin,request_id,revision):
        if not bundle.password.startswith("node_") or str(UUID(request_id))!=request_id or revision<1:raise ValueError("接管请求无效")
        wanted=render(bundle,origin,self.root)
        with self.locked():
            j=self._read()
            if j and j.get("state")=="active" and j["request"]==request_id and j["revision"]==revision:return self.status()
            if j and (j["state"]!="active" or revision<=j["revision"] or j["fmt"]!=bundle.format):raise ValueError("源托管状态或版本冲突")
            if not j:j={"snapshot":request_id,"state":"applying","revision":0,"fmt":bundle.format,"files":{}}
            files=j["files"];replacement={}
            scoped=bundle.format=="apk" and all(e.apk_os=="openwrt" for e in bundle.entries)
            paths=(set() if scoped else set(_files(self.root,bundle.format)))|set(wanted)|{self.root/n for n in files}
            if scoped and any(p.exists() and str(p.relative_to(self.root)) not in files for p in wanted):raise ValueError("Tenon 专用路径已被占用，不会覆盖")
            if len(paths)>MAX_FILES:raise ValueError("源文件过多")
            for p in sorted(paths):
                _safe(p,self.root)
                rel=str(p.relative_to(self.root));old=p.read_bytes() if p.exists() else None
                mode=(stat.S_IMODE(p.stat().st_mode) if old is not None else None)
                if old is not None and (p.stat().st_uid!=os.geteuid() or p.stat().st_gid!=os.getegid()):raise ValueError("外部拥有者的配置不能自动接管")
                actual=_sha(old) if old is not None else None
                if rel in files and files[rel]["expected"]!=actual:raise ValueError("源文件已被外部修改")
                if rel not in files:
                    backup=self.state/(j["snapshot"]+"-"+_sha(rel.encode()))
                    if old is not None:_atomic(backup,old,0o600)
                    files[rel]={"backup":backup.name if old is not None else None,"mode":mode,"before":actual,"expected":actual}
                # 原有源保留可恢复的私有快照；独立 .sources/.repo 用注释禁用，不删除宿主文件。
                replacement[p]=wanted.get(p,(b"# Managed by Tenon; previous source saved.\n",mode or 0o600))
                files[rel]["previous"]=actual;files[rel]["expected"]=_sha(replacement[p][0])
            j.update(request=request_id,state="applying",revision=revision);self._save(j)
            for p,(v,m) in replacement.items():_atomic(p,v,m)
            j["state"]="active";self._save(j);return self.status()
    def restore(self,snapshot):
        if str(UUID(snapshot))!=snapshot:raise ValueError("源快照无效")
        with self.locked():
            j=self._read()
            if not j:return self.status()
            if j["snapshot"]!=snapshot:raise ValueError("源快照不匹配")
            # 在第一次写回前检查全部文件，既支持中断续做，也不覆盖管理人新改动。
            for rel,f in j["files"].items():
                p=self.root/rel;_safe(p,self.root)
                got=_sha(p.read_bytes()) if p.exists() else None
                if got not in (f["before"],f["expected"],f.get("previous")):raise ValueError("源文件已被外部修改")
                if f["backup"]:
                    b=self.state/f["backup"];_safe(b,self.root)
                    if _sha(b.read_bytes())!=f["before"]:raise ValueError("源备份校验失败")
            j["state"]="restoring";self._save(j)
            for rel,f in j["files"].items():
                p=self.root/rel
                if f["backup"]:_atomic(p,(self.state/f["backup"]).read_bytes(),f["mode"])
                elif p.exists():p.unlink()
            (self.state/"journal.json").unlink()
            for f in j["files"].values():
                if f["backup"]:(self.state/f["backup"]).unlink(missing_ok=True)
            return self.status()
