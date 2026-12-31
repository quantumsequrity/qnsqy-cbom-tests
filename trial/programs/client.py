"""One request with the defaults of Python. Arguments: port, and "1.2" for TLS 1.2 at most."""
import platform
import ssl
import sys
import urllib.request

if len(sys.argv) < 2:
    print("Python", platform.python_version(), ssl.OPENSSL_VERSION)
else:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # the certificate of the trial, the key exchange stays as it is
    if len(sys.argv) > 2:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    with urllib.request.urlopen("https://localhost:%s/" % sys.argv[1], context=context, timeout=15) as answer:
        print("HTTP", answer.status, len(answer.read()), "bytes")
