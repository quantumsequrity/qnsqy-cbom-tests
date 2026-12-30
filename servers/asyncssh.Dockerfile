# The same in Python, for the key exchange that OpenSSH does not have.
FROM python:3.12-slim
RUN pip install --no-cache-dir --disable-pip-version-check asyncssh==2.25.0
COPY server.py /
ENTRYPOINT ["python", "-u", "/server.py"]
