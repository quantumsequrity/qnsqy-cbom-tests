"""An SSH server (AsyncSSH) that allows one key exchange only. usage: server.py KEX PORT PASSWORD-FILE"""
import asyncio, pathlib, sys
import asyncssh

KEX, PORT, PASSWORD = sys.argv[1], int(sys.argv[2]), pathlib.Path(sys.argv[3]).read_text().strip()


class Server(asyncssh.SSHServer):
    def password_auth_supported(self): return True
    def validate_password(self, username, password): return username == 'tester' and password == PASSWORD


async def answer(process):
    process.stdout.write('hello\n' if process.command == 'echo hello' else 'another command\n')
    process.exit(0)


async def main():
    keys = [asyncssh.generate_private_key('ssh-ed25519'), asyncssh.generate_private_key('ecdsa-sha2-nistp256')]
    await asyncssh.create_server(Server, '', PORT, server_host_keys=keys, kex_algs=[KEX], process_factory=answer, login_timeout=30)
    print('listening, only', KEX, 'AsyncSSH', asyncssh.__version__, flush=True)
    await asyncio.Event().wait()

asyncio.run(main())
