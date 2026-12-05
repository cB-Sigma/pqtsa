#!/bin/sh
# Download BouncyCastle 1.87 into DIR, check the jars against pinned SHA-256
# sums, and print PQTSA_BC_CLASSPATH=... for the interop test.
#
#   eval "$(interop/bc/fetch.sh /tmp/bc | sed 's/^/export /')"
#   go test -run TestBouncyCastle -v .
set -eu
dir=${1:?usage: fetch.sh DIR}
mkdir -p "$dir"
cp=""
for spec in \
  bcprov:12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa \
  bcpkix:a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1 \
  bcutil:af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0
do
  name=${spec%%:*} sum=${spec#*:}
  jar="$dir/$name-jdk18on-1.87.jar"
  [ -f "$jar" ] || curl -fsSL -o "$jar" "https://repo1.maven.org/maven2/org/bouncycastle/$name-jdk18on/1.87/$name-jdk18on-1.87.jar"
  echo "$sum  $jar" | sha256sum -c - >&2
  cp="$cp${cp:+:}$jar"
done
echo "PQTSA_BC_CLASSPATH=$cp"
