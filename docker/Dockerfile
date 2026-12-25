# syntax=docker/dockerfile:1
FROM debian:trixie AS openssl
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl build-essential \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL -o openssl.tar.gz https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz \
    && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c \
    && tar xf openssl.tar.gz \
    && cd openssl-${OPENSSL_VERSION} \
    && ./config --prefix=/opt/openssl --libdir=lib --openssldir=/opt/openssl/ssl \
    && make -j"$(nproc)" \
    && make install_sw

FROM debian:trixie AS softhsm
ARG SOFTHSM_COMMIT=f3f1a8c37b06216f7903d1c30151972cba84e696
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git build-essential autoconf automake libtool pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY --from=openssl /opt/openssl /opt/openssl
ENV LD_LIBRARY_PATH=/opt/openssl/lib
WORKDIR /src
RUN git clone https://github.com/softhsm/SoftHSMv2.git \
    && cd SoftHSMv2 \
    && git checkout ${SOFTHSM_COMMIT} \
    && sh autogen.sh \
    && ./configure --prefix=/opt/softhsm --with-crypto-backend=openssl --with-openssl=/opt/openssl --disable-p11-kit --disable-gost \
    && grep -A1 "checking for ML-DSA support" config.log | grep -q "result: yes" \
    && grep -A1 "checking for ML-KEM support" config.log | grep -q "result: yes" \
    && grep -A1 "checking for SLH-DSA support" config.log | grep -q "result: yes" \
    && make -j"$(nproc)" \
    && make install

FROM node:22-bookworm-slim AS console
WORKDIR /console
RUN corepack enable
COPY console/package.json console/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY console/ ./
RUN pnpm build

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY Directory.Build.props ./
COPY src/Kripta.Pkcs11/Kripta.Pkcs11.csproj src/Kripta.Pkcs11/
COPY src/Kripta.Pkcs11.Api/Kripta.Pkcs11.Api.csproj src/Kripta.Pkcs11.Api/
COPY README.md ./
RUN dotnet restore src/Kripta.Pkcs11.Api/Kripta.Pkcs11.Api.csproj
COPY src/ src/
RUN dotnet publish src/Kripta.Pkcs11.Api/Kripta.Pkcs11.Api.csproj -c Release -o /app/publish --no-restore
COPY --from=console /console/dist /app/publish/wwwroot

FROM mcr.microsoft.com/dotnet/aspnet:10.0
RUN apt-get update && apt-get install -y --no-install-recommends curl libgcc-s1 util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/kripta --create-home kripta \
    && mkdir -p /var/lib/softhsm/tokens /var/lib/kripta /usr/local/lib/softhsm \
    && chown -R kripta:kripta /var/lib/softhsm /var/lib/kripta
COPY --from=openssl /opt/openssl/lib/libcrypto.so.3 /opt/openssl/lib/libssl.so.3 /usr/local/lib/
COPY --from=softhsm /opt/softhsm/lib/softhsm/libsofthsm2.so /usr/local/lib/softhsm/
COPY --from=softhsm /opt/softhsm/bin/softhsm2-util /usr/local/bin/
RUN mkdir -p /opt/softhsm/lib/softhsm \
    && ln -s /usr/local/lib/softhsm/libsofthsm2.so /opt/softhsm/lib/softhsm/libsofthsm2.so
COPY --from=build /app/publish /app
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh && ldconfig
ENV LD_LIBRARY_PATH=/usr/local/lib
ENV PKCS11_LIB=/usr/local/lib/softhsm/libsofthsm2.so
ENV SOFTHSM2_CONF=/etc/softhsm2.conf
ENV PKCS11_TOKEN_LABEL=kripta
ENV AUDIT_PATH=/var/lib/kripta/audit.jsonl
ENV ASPNETCORE_URLS=http://0.0.0.0:8080
WORKDIR /app
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=12 CMD curl -fsS http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["/entrypoint.sh"]
