#!/bin/sh
# Build and install each source tarball in /src into /opt/<name>.
set -eu

for tarball in /src/*.tar; do
    name=$(basename "$tarball" .tar)
    echo "=== building $name"
    mkdir -p /build
    tar -C /build -xf "$tarball"
    cd "/build/$name"
    NOCONFIGURE=1 ./autogen.sh >/dev/null
    ./configure --prefix="/opt/$name" --with-dblib=none \
        --enable-gssapi --with-gss_impl=mit >/dev/null
    make -j"$(nproc)" >/dev/null
    make install >/dev/null
    test -e "/opt/$name/lib/sasl2/libgssapiv2.so"
done
