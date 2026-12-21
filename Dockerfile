# syntax=docker/dockerfile:1
FROM ubuntu:24.04 AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates cmake g++ libpq-dev libssl-dev ninja-build perl pkg-config xz-utils \
    && rm -rf /var/lib/apt/lists/*

ADD --checksum=sha256:cd837bb9fd631e20439a04eaa0c2f252f19ad92fdf5adf10229d0fbc2fab2d53 \
    https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtbase-everywhere-src-6.12.1.tar.xz /tmp/qtbase.tar.xz
ADD --checksum=sha256:a8d91e4649b22e9f606eb1f363a10f77ac82d1c22945d5ff3c88a8f7410a0d8e \
    https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtwebsockets-everywhere-src-6.12.1.tar.xz /tmp/qtwebsockets.tar.xz
ADD --checksum=sha256:eb2004bc8a9703f19530bc2f95e1b5ab7bbdd719ece8b8b028a7f304d623c02b \
    https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qthttpserver-everywhere-src-6.12.1.tar.xz /tmp/qthttpserver.tar.xz

ARG BUILD_JOBS=4
RUN mkdir -p /tmp/qtbase /tmp/qtwebsockets /tmp/qthttpserver \
    && tar -xJf /tmp/qtbase.tar.xz --strip-components=1 -C /tmp/qtbase \
    && tar -xJf /tmp/qtwebsockets.tar.xz --strip-components=1 -C /tmp/qtwebsockets \
    && tar -xJf /tmp/qthttpserver.tar.xz --strip-components=1 -C /tmp/qthttpserver \
    && cmake -S /tmp/qtbase -B /tmp/build-qtbase -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/qt \
        -DQT_BUILD_TESTS=OFF -DQT_BUILD_EXAMPLES=OFF \
        -DFEATURE_gui=OFF -DFEATURE_widgets=OFF -DFEATURE_sql=OFF \
        -DFEATURE_dbus=OFF -DFEATURE_icu=OFF -DFEATURE_openssl_linked=ON \
    && cmake --build /tmp/build-qtbase --parallel "${BUILD_JOBS}" \
    && cmake --install /tmp/build-qtbase \
    && /opt/qt/bin/qt-cmake -S /tmp/qtwebsockets -B /tmp/build-qtwebsockets -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/qt \
        -DQT_BUILD_TESTS=OFF -DQT_BUILD_EXAMPLES=OFF \
    && cmake --build /tmp/build-qtwebsockets --parallel "${BUILD_JOBS}" \
    && cmake --install /tmp/build-qtwebsockets \
    && /opt/qt/bin/qt-cmake -S /tmp/qthttpserver -B /tmp/build-qthttpserver -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/qt \
        -DQT_BUILD_TESTS=OFF -DQT_BUILD_EXAMPLES=OFF \
    && cmake --build /tmp/build-qthttpserver --parallel "${BUILD_JOBS}" \
    && cmake --install /tmp/build-qthttpserver \
    && rm -rf /tmp/qt*.tar.xz /tmp/qtbase /tmp/qtwebsockets /tmp/qthttpserver /tmp/build-qt*

WORKDIR /app
COPY CMakeLists.txt .
COPY server ./server
COPY src ./src
COPY public/vendor ./public/vendor
RUN /opt/qt/bin/qt-cmake -S . -B /app-build -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DLINEA_SERVER_ONLY=ON -DBUILD_TESTING=OFF \
    && cmake --build /app-build --target linea-server --parallel "${BUILD_JOBS}" \
    && mkdir -p /qt-runtime/lib /qt-runtime/plugins \
    && cp -P /opt/qt/lib/libQt6*.so* /qt-runtime/lib/ \
    && cp -R /opt/qt/plugins/tls /qt-runtime/plugins/

FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl libpq5 libssl3t64 libstdc++6 openssl zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 pereklik \
    && useradd --system --uid 10001 --gid pereklik --no-create-home pereklik \
    && install -d -m 0700 -o pereklik -g pereklik /data /tls

COPY --from=build /qt-runtime /opt/qt
COPY --from=build /app-build/linea-server /usr/local/bin/linea-server
COPY --chmod=755 scripts/prepare-server-tls.sh /usr/local/bin/prepare-server-tls

RUN printf '%s\n' /opt/qt/lib > /etc/ld.so.conf.d/pereklik-qt.conf && ldconfig

ENV QT_PLUGIN_PATH=/opt/qt/plugins
USER pereklik
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/linea-server"]
CMD ["--host", "0.0.0.0", "--port", "8787", "--cert", "/tls/server.pem", "--key", "/tls/server.key"]
