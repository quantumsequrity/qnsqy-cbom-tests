/* One connection with the defaults of wolfSSL. Argument: port. */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    struct sockaddr_in address;
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    char buffer[4096];
    int fd, n, all = 0;

    if (argc < 2) {
        printf("wolfSSL %s\n", wolfSSL_lib_version());
        return 0;
    }
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)atoi(argv[1]));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        perror("connect");
        return 1;
    }
    wolfSSL_Init();
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()); /* the highest version, down to the lowest that is built in */
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL); /* the certificate of the trial */
    ssl = wolfSSL_new(ctx);
    wolfSSL_set_fd(ssl, fd);
    if (wolfSSL_connect(ssl) != WOLFSSL_SUCCESS) {
        printf("no connection: %s\n", wolfSSL_ERR_error_string(wolfSSL_get_error(ssl, 0), buffer));
        return 1;
    }
    printf("%s %s\n", wolfSSL_get_version(ssl), wolfSSL_get_curve_name(ssl));
    wolfSSL_write(ssl, request, (int)strlen(request));
    while ((n = wolfSSL_read(ssl, buffer, sizeof(buffer))) > 0)
        all += n;
    printf("bytes received: %d\n", all);
    wolfSSL_shutdown(ssl);
    close(fd);
    return 0;
}
