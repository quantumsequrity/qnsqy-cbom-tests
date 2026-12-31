# Login through eight directory servers, and the TLS group of each

Newer updates of OpenJDK offer the hybrid key exchange X25519MLKEM768. This
trial logs a user in to Keycloak (the nightly build) through LDAP federation,
over LDAPS and over StartTLS, and reads from the bytes on the wire what the two
sides agreed on. It does so with three versions of Java, with and without the
Keycloak feature `tls-hybrid-key-exchange`.

| File | What it does |
|---|---|
| `servers/`, `servers.sh`, `servers.json` | eight directory servers in containers, each with one user |
| `watch.py` | stands between Keycloak and the servers, reads the handshake, passes the ClientHello on in pieces of 1,400 bytes |
| `drive.py` | starts Keycloak, sets the federation provider up, logs in on the login page |
| `runs.sh` | the seven runs |
| `table.py` | the tables, and the count of the planned rows |
| `certs.sh` | a test CA and certificates, made for each run |

The passwords and certificates are made anew for each run and are never printed.
