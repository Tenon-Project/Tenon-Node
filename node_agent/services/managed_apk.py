"""Typed APK configuration; no credential is ever part of a URL or argv."""
from __future__ import annotations
import contextlib
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

def entry_ok(entry):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec,rsa
    if entry.apk_os not in ("openwrt","alpine") or not 1<=len(entry.apk_paths)<=64 or not 1<=len(entry.apk_public_keys)<=8:
        raise ValueError("APK 分区或公钥数量无效")
    for path in entry.apk_paths:
        parts=path.split("/")
        if not 1<=len(parts)<=9 or any(v in (".","..") or not re.fullmatch(r"[A-Za-z0-9_+.~-]{1,128}",v) for v in parts):
            raise ValueError("APK 分区无效")
        if entry.apk_os=="openwrt" and parts[-1]!="packages.adb":raise ValueError("OpenWrt 必须绑定完整索引")
    for name,pem in entry.apk_public_keys.items():
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.@_+-]{0,125}\.(pub|pem)",name) or len(pem)>16384 or not pem.startswith("-----BEGIN PUBLIC KEY-----"):
            raise ValueError("APK 公钥名称或内容无效")
        key=serialization.load_pem_public_key(pem.encode("ascii"))
        if not (isinstance(key,rsa.RSAPublicKey) and 2048<=key.key_size<=8192 or isinstance(key,ec.EllipticCurvePublicKey) and isinstance(key.curve,ec.SECP256R1)):
            raise ValueError("不支持该 APK 公钥")


def credential(bundle):
    return f"machine {urlsplit(bundle.origin).hostname} login {bundle.username} password {bundle.password}\n"


def merge_netrc(text,bundle):
    begin="# TENON APK BEGIN";end="# TENON APK END"
    rows=text.splitlines(keepends=True)
    hits=[i for i,s in enumerate(rows) if s.rstrip("\r\n") in (begin,end)]
    if hits:
        if len(hits)!=2 or rows[hits[0]].strip()!=begin or rows[hits[1]].strip()!=end:raise ValueError("netrc 托管标记冲突")
        del rows[hits[0]:hits[1]+1]
    remaining="".join(rows);host=urlsplit(bundle.origin).hostname
    if re.search(r"(?im)(?:^|\s)machine\s+"+re.escape(host)+r"(?=\s|$)",remaining) or re.search(r"(?im)^\s*default(?:\s|$)",remaining):
        raise ValueError("当前 netrc 已有匹配凭证，不会覆盖")
    # Put the scoped credential before any fallback while preserving unrelated entries byte-for-byte.
    return begin+"\n"+credential(bundle)+end+"\n"+remaining


def render(bundle,root,private=None):
    from .managed_repos import _safe,CA_REL
    from . import openwrt_apk_scope as scope
    osnames={e.apk_os for e in bundle.entries}
    scoped=osnames=={"openwrt"}
    base=(private or root/scope.SCOPE) if scoped else private
    result={};urls=[];keydir=base/"keys" if base else root/"etc/apk/keys"
    if len(osnames)!=1:raise ValueError("APK 源布局混合")
    for entry in bundle.entries:
        entry_ok(entry)
        for key,pem in entry.apk_public_keys.items():
            file=keydir/key;value=((pem.rstrip()+"\n").encode(),0o644)
            if file in result and result[file]!=value:raise ValueError("APK 公钥名称冲突")
            result[file]=value
        urls.extend(bundle.origin+"/apk/"+entry.slug+"/"+p for p in entry.apk_paths)
    sourcefile=base/"repositories" if base else root/"etc/apk/repositories"
    result[sourcefile]=(("\n".join(urls)+"\n").encode(),0o644)
    if scoped:
        scope.tools(root) # Never install a configuration which cannot authenticate safely.
        if private:scope.memory_path(private)
        result[base/"netrc"]=(credential(bundle).encode(),0o600)
        if not private:
            ca=root/CA_REL;_safe(ca,root)
            if not ca.is_file() or ca.stat().st_size>262144:raise ValueError("缺少受信面板 CA")
            result[base/"ca.pem"]=(ca.read_bytes(),0o644)
            result[root/scope.WRAPPER]=(scope.SCRIPT,0o755)
        return result
    if not private:
        netrc=root/"root/.netrc";_safe(netrc,root)
        if netrc.exists() and netrc.stat().st_mode&0o077:raise ValueError("现有 netrc 不是私有文件")
        prior=netrc.read_text() if netrc.exists() else ""
        result[netrc]=(merge_netrc(prior,bundle).encode(),0o600)
        ca=root/CA_REL;_safe(ca,root)
        if not ca.is_file() or ca.stat().st_size>256*1024:raise ValueError("面板 CA 未按信任引导安装")
        result[root/"etc/apk/ca.pem"]=(ca.read_bytes(),0o644)
    return result


@contextlib.contextmanager
def ephemeral_auth(bundle,root=Path("/"),repo=None):
    """Use a host-scoped netrc stored only in a sealed memory fd, not wildcard HTTP_AUTH."""
    import fcntl
    from .managed_repos import CA_REL
    if all(e.apk_os=="openwrt" for e in bundle.entries):
        from . import openwrt_apk_scope as scope
        if not repo:raise ValueError("OpenWrt APK 缺少单次包源")
        env=scope.scoped_env(root,Path(repo))
        yield env,()
        return
    if not hasattr(os,"memfd_create"):raise ValueError("APK 临时身份需要 Linux memfd")
    fd=os.memfd_create("tenon-apk-auth",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        os.fchmod(fd,0o600);os.write(fd,credential(bundle).encode());os.lseek(fd,0,os.SEEK_SET)
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SEAL)
        yield {"NETRC":f"/proc/self/fd/{fd}","SSL_CERT_FILE":str(root/CA_REL)},(fd,)
    finally:os.close(fd)
