#!/bin/bash
# Build from the installed wheel. Never ship a console script tied to a CI venv.
set -euo pipefail
format=${1:?Expected deb or rpm}
version=$(python -c "import tomllib; print(tomllib.load(open('pyproject.toml','rb'))['project']['version'])")
if [[ ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_NAME#v} != "$version" ]]; then
    echo "The release tag must match pyproject.toml ($version)" >&2
    exit 1
fi
case "$format" in
    deb) arch=amd64; pcap=libpcap0.8 ;;
    rpm) arch=x86_64; pcap=libpcap ;;
    *) exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/root"
mkdir -p "$root/usr/bin" "$work/test"
python -m PyInstaller --noconfirm --onedir --name leetha \
    --collect-data leetha --collect-all psycopg_binary \
    --workpath "$work/build" --specpath "$work" --distpath "$root/usr/lib" \
    src/leetha/cli.py
ln -s ../lib/leetha/leetha "$root/usr/bin/leetha"
package="$PWD/leetha-$version-$arch.$format"
fpm -s dir -t "$format" -n leetha -v "$version" -a "$arch" \
    --depends "$pcap" --description "Leetha network inventory and monitoring" \
    --url https://github.com/tjnull/leetha --license GPL-3.0 \
    --package "$package" -C "$root" usr/bin/leetha usr/lib/leetha

# Test the delivered files, outside both the source tree and build environment.
cd "$work/test"
if [[ $format == deb ]]; then
    dpkg-deb --extract "$package" .
else
    rpm2cpio "$package" | cpio -idm --quiet
fi
export LEETHA_DATA_DIR="$work/data" LEETHA_CACHE_DIR="$work/cache" PSYCOPG_IMPL=binary
./usr/bin/leetha check-bundle
./usr/bin/leetha --version | grep -Fx "leetha $version"
