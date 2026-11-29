#!/usr/bin/env bash
# Build libbox for Android with a deliberately minimal tag set.
#
# Why so few tags
# ---------------
# This build exists for exactly one job: run hysteria v1 (定制版, wechat-video +
# protocol v4) and hysteria v2. Everything else sing-box ships is left out, so
# the AAR stays small and the link step has fewer moving parts.
#
#   with_quic   both hysteria families are QUIC transports. This tag registers
#               hysteria, hysteria2 and tuic together (see include/quic.go);
#               there is no per-protocol tag, so tuic comes along for free.
#   with_gvisor the tun inbound needs a userspace TCP/IP stack. `system` and
#               `mixed` both break on this device once the app excludes itself
#               from the VPN (see the SFA customisation notes), so gvisor is
#               mandatory rather than optional.
#
# Why NOT the other tags
# ----------------------
#   with_naive_outbound  pulls cronet-go, whose prebuilt static libs use a
#                        newer LLVM than the runner NDK:
#                          ld.lld: error: libcronet.a(private_typeinfo.o):
#                          unknown relocation (315) against symbol typeinfo
#   with_utls / with_wireguard / with_clash_api / with_usbip / with_openvpn /
#   with_openconnect / with_tailscale
#                        unused here; each drags in extra dependencies.
#   badlinkname          actively breaks the link on Go 1.26: it hard-links
#                        encoding/json.encoderCache, which no longer exists in
#                        this Go release, so oomkiller fails with
#                          link: .../service/oomkiller:
#                          invalid reference to encoding/json.encoderCache
#                        Do not add it back. Verified by building
#                        ./cmd/regcheck with and without the tag.
#   tfogo_checklinkname0 only needed alongside badlinkname; harmless but the
#                        pair is dropped together.
#
# Verified working combination: with_gvisor,with_quic
#   -> outbound hysteria (v1) present, outbound hysteria2 (v2) present
#   -> inbound  hysteria (v1) present, inbound  hysteria2 (v2) present

set -euo pipefail

ANDROID_API_MAIN=24
ANDROID_API_LEGACY=21

TAGS_BASE=(
  with_gvisor
  with_quic
)

VERSION="${1:-}"
if [ -z "$VERSION" ]; then
  VERSION="$(git describe --tags --always 2>/dev/null || echo unknown)"
fi

LDFLAGS="-X github.com/sagernet/sing-box/constant.Version=${VERSION}"
LDFLAGS="$LDFLAGS -X runtime.godebugDefault=multipathtcp=0,tlssha1=1"
LDFLAGS="$LDFLAGS -checklinkname=0 -s -w"

join_tags() { local IFS=,; echo "$*"; }

build_variant() {
  local api="$1" out="$2"; shift 2
  local tags
  tags="$(join_tags "$@")"
  echo "==> building $out (androidapi=$api)"
  echo "    tags: $tags"
  gomobile bind \
    -v \
    -o "$out" \
    -target android \
    -androidapi "$api" \
    -javapkg=io.nekohasekai \
    -libname=box \
    -trimpath \
    -buildvcs=false \
    -ldflags "$LDFLAGS" \
    -tags "$tags" \
    ./experimental/libbox
}

build_variant "$ANDROID_API_MAIN" libbox.aar "${TAGS_BASE[@]}"
build_variant "$ANDROID_API_LEGACY" libbox-legacy.aar "${TAGS_BASE[@]}"

ls -lh libbox.aar libbox-legacy.aar
sha256sum libbox.aar libbox-legacy.aar
