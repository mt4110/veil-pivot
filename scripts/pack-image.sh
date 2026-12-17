#!/bin/sh
# Pack a separately built static worker without a Docker daemon.
set -eu
if [ "$#" -ne 3 ]; then
    echo 'usage: sh scripts/pack-image.sh amd64|arm64 WORKER NEW_DIRECTORY' >&2
    exit 2
fi
arch=$1
worker=$2
dest=$3
case "$arch" in
    amd64) machine='Advanced Micro Devices X86-64' ;;
    arm64) machine='AArch64' ;;
    *) exit 2 ;;
esac
export LC_ALL=C
header=$(readelf -h "$worker")
program=$(readelf --wide --program-headers --dynamic "$worker")
case "$header" in *"$machine"*) ;; *) echo 'Unexpected ELF architecture' >&2; exit 2;; esac
case "$program" in *INTERP*|*NEEDED*) echo 'Worker must be statically linked' >&2; exit 2;; esac
case "$program" in *LOAD*) ;; *) echo 'Worker must have loadable segments' >&2; exit 2;; esac
umask 077
mkdir -- "$dest"
mkdir -- "$dest/files"
install -m 755 -- "$worker" "$dest/files/pivot-worker"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$dest/files" -cf "$dest/files/layer.tar" pivot-worker
layer=$(sha256sum "$dest/files/layer.tar")
printf '{"architecture":"%s","os":"linux","config":{"User":"65532:65532","Entrypoint":["/pivot-worker"]},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}\n' "$arch" "${layer%% *}" > "$dest/files/config.json"
cfg=$(sha256sum "$dest/files/config.json")
printf '%s\n' '[{"Config":"config.json","RepoTags":["veil-pivot-worker:local-v1"],"Layers":["layer.tar"]}]' > "$dest/files/manifest.json"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$dest/files" -cf "$dest/pivot-image.tar" config.json manifest.json layer.tar
archive=$(sha256sum "$dest/pivot-image.tar")
printf '{"arch":"%s","image_id":"%s","tar_sha256":"%s"}\n' "$arch" "${cfg%% *}" "${archive%% *}"
