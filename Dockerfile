FROM alpine:3.24 AS libssh2
RUN apk add --no-cache build-base cmake openssl-dev zlib-dev
ADD https://github.com/libssh2/libssh2.git#2f9e833ec463c6d12ca48916b6aada9fb121e140 /src
RUN cmake -S /src -B /b -DCMAKE_BUILD_TYPE=Release -DCRYPTO_BACKEND=OpenSSL \
      -DENABLE_ZLIB_COMPRESSION=ON -DBUILD_STATIC_LIBS=OFF \
      -DBUILD_EXAMPLES=OFF -DBUILD_TESTING=OFF \
      -DCMAKE_C_FLAGS="-DLIBSSH2_RSA_SHA1_ENABLE -DLIBSSH2_KEX_SHA1_ENABLE -DLIBSSH2_HMAC_SHA1_ENABLE \
        -DLIBSSH2_3DES_ENABLE -DLIBSSH2_MD5_ENABLE" \
 && cmake --build /b

FROM nexterm/aio:1.2.3-BETA
COPY --from=libssh2 /b/src/libssh2.so.1.0.1 /usr/lib/
