FROM gcr.io/oss-fuzz-base/base-builder

# Vexor builds with exactly Zig 0.15.2.
RUN apt-get update -qq && \
    apt-get install -y -qq libjemalloc-dev xz-utils curl && \
    rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/zig.tar.xz https://ziglang.org/download/0.15.2/zig-x86_64-linux-0.15.2.tar.xz && \
    echo "02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239  /tmp/zig.tar.xz" | sha256sum -c - && \
    mkdir -p /opt/zig && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1 && \
    rm /tmp/zig.tar.xz
ENV PATH="/opt/zig:${PATH}"

COPY . $SRC/vexor
COPY .clusterfuzzlite/build.sh $SRC/build.sh
WORKDIR $SRC/vexor
