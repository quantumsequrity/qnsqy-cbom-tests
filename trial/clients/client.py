import sys
import pulsar
c = pulsar.Client(sys.argv[1], tls_trust_certs_file_path=sys.argv[2], tls_validate_hostname=True, operation_timeout_seconds=8)
try: print('sent', c.create_producer('python').send(b'x'))
except Exception as e: print('FAIL', e)
c.close()
