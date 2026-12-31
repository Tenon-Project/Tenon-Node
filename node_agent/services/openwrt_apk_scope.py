"""OpenWrt scope is additive: leave /usr/bin/wget and stock apk source configuration untouched."""
import hashlib
import os
import stat
from pathlib import Path

SCOPE="etc/tenon-node/managed-apk"
WRAPPER="usr/local/bin/tenon-apk"
TOOLS="opt/node-client/libexec/tenon-apk"
SAFE_PATH="/usr/sbin:/usr/bin:/sbin:/bin"
SCRIPT=b"""#!/bin/sh
set -eu
# Managed by Tenon: only this command acquires the node's scoped source identity.
PATH=/usr/sbin:/usr/bin:/sbin:/bin;export PATH
base=/etc/tenon-node/managed-apk
bin=/opt/node-client/libexec/tenon-apk
[ "$(id -u)" = 0 ] || { echo 'tenon-apk requires root' >&2; exit 77; }
[ "$#" -ge 1 ] && [ "$#" -le 33 ] || exit 64
act=$1;shift
case "$act" in
 update) [ "$#" = 0 ] || exit 64 ;;
 add|policy|search) [ "$#" -ge 1 ] || exit 64 ;;
 *) echo 'usage: tenon-apk update | add PACKAGE... | policy PACKAGE... | search PACKAGE' >&2; exit 64 ;;
esac
for pkg do
 case "$pkg" in [a-z0-9]*) ;; *) exit 64;; esac
 case "$pkg" in *[!a-z0-9.+_-]*) exit 64;; esac
 [ "${#pkg}" -le 127 ] || exit 64
done
unset HTTP_AUTH HTTP_PROXY_AUTH http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
(cd "$bin" && sha256sum -c SHA256SUMS >/dev/null) || exit 78
client=
for p in /usr/bin/apk /sbin/apk /bin/apk; do if [ -x "$p" ]; then client=$p;break;fi;done
[ -n "$client" ] || exit 69
PATH="$bin:$PATH"; NETRC="$base/netrc"; SSL_CERT_FILE="$base/ca.pem"; TENON_APK_SOURCES="$base/repositories"
export PATH NETRC SSL_CERT_FILE TENON_APK_SOURCES
exec "$client" --repositories-file "$base/repositories" --keys-dir "$base/keys" --no-cache "$act" "$@"
"""

def tools(root):
    path=root/TOOLS
    # Trust all directory components inside the managed target root, not just the two files.
    # A writable parent could otherwise swap an apparently immutable release directory.
    chain=[root.joinpath(*Path(TOOLS).parts[:i]) for i in range(1,len(Path(TOOLS).parts)+1)]
    for p in (*chain,path/"wget",path/"SHA256SUMS"):
        if p.resolve()!=p:raise ValueError("OpenWrt APK 传输组件路径不可信")
        st=p.stat()
        if st.st_uid!=0 or st.st_mode&0o022:raise ValueError("OpenWrt APK 传输组件可被外部修改")
    manifest=path/"SHA256SUMS";exe=path/"wget"
    if not manifest.is_file() or manifest.stat().st_size>128 or not exe.is_file() or not 1<=exe.stat().st_size<=8*1024**2 or not os.access(exe,os.X_OK):
        raise ValueError("节点发行版缺少对应架构的受信 APK 读取器")
    with exe.open("rb") as fp:
        if fp.read(4)!=b"\x7fELF":raise ValueError("节点 APK 组件格式无效")
        fp.seek(0);digest=hashlib.file_digest(fp,"sha256").hexdigest()
    if manifest.read_text("ascii").strip()!=digest+"  wget":raise ValueError("节点 APK 传输组件摘要不符")
    return path

def memory_path(path):
    from pathlib import PurePosixPath
    path=path.resolve();matches=[]
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        a,sep,b=line.partition(" - ")
        if not sep:continue
        cols=a.split();fs=b.split()
        if len(cols)<5 or not fs:continue
        mount=PurePosixPath(cols[4])
        if path.is_relative_to(mount):matches.append((len(mount.parts),fs[0]))
    if not matches or max(matches)[1]!="tmpfs":raise ValueError("APK 临时凭证要求私有 tmpfs")

def scoped_env(root,repo):
    d=tools(root)
    return {"PATH":str(d)+":"+SAFE_PATH,"NETRC":str(repo.parent/"netrc"),"SSL_CERT_FILE":str(root/"etc/tenon-node/pki/panel-public-ca.pem"),"TENON_APK_SOURCES":str(repo)}
