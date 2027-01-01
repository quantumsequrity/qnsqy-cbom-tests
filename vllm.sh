#!/bin/bash
# Runs inside debian:13. vLLM on a host whose OpenSSL is allowed to use only its FIPS provider: does each way to serve TLS keep to that? The release and today's main, out of the published wheels.
set -u; export DEBIAN_FRONTEND=noninteractive; apt-get update -qq > /dev/null; apt-get install -qq -y openssl openssl-provider-fips python3 python3-venv curl unzip ca-certificates > /tmp/apt.log 2>&1 || { tail -n 5 /tmp/apt.log; exit 1; }
cd "$(mktemp -d)"; T=$PWD
# --- before the host is limited: downloads, a certificate, a tiny model folder
python3 - <<'P' > urls
import json,re,urllib.request as u
j=json.load(u.urlopen('https://pypi.org/pypi/vllm/json')); print(j['info']['version'],[f['url'] for f in j['urls'] if f['filename'].endswith('x86_64.whl')][0])
h=u.urlopen('https://wheels.vllm.ai/nightly/vllm/').read().decode(); c=re.search(r'commit ([0-9a-f]{40})',h)[1]; print('main-'+c[:10],'https://wheels.vllm.ai/'+re.search(r'href="\.\./\.\./([^"]*x86_64\.whl)"',h)[1])
P
i=0; while read -r name url; do i=$((i + 1)); curl -fsSL -o w$i.whl "$url" && unzip -q -j w$i.whl vllm/vllm-rs -d b$i && chmod +x b$i/vllm-rs; echo "$name" > b$i/name; echo "wheel $name: $(stat -c %s w$i.whl) bytes; in vllm-rs: $(grep -a -o -m1 'OpenSSL 3\.[0-9.]* [0-9]* [A-Z][a-z]* 20[0-9]*' b$i/vllm-rs | head -n 1); libssl or libcrypto of the system: $(ldd b$i/vllm-rs | grep -c 'libssl\|libcrypto')"; done < urls
C=$(sed -n 's/^main-//p' b2/name); for f in docs/usage/security.md; do curl -fsSL "https://raw.githubusercontent.com/vllm-project/vllm/$C/$f" > page.md; echo "the page at main $C:"; grep -n -i 'crypto provider\|host.s OpenSSL\|OpenSSL' page.md | cut -c1-330; done
python3 -m venv v > /dev/null; v/bin/pip -q install uv 2> /dev/null; v/bin/uv python install 3.12 --install-dir "$T/uvpy" > /dev/null 2>&1; UV=$(ls "$T"/uvpy/*/bin/python3.12 | head -n 1); echo "Python of uv: $($UV -c 'import ssl,sys;print(sys.version.split()[0],ssl.OPENSSL_VERSION)')"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost 2> /dev/null; cp /etc/ssl/openssl.cnf open.cnf
mkdir m; echo '{"architectures":["LlamaForCausalLM"],"model_type":"llama","hidden_size":16,"intermediate_size":32,"num_attention_heads":2,"num_hidden_layers":1,"num_key_value_heads":2,"vocab_size":4,"max_position_embeddings":128,"bos_token_id":1,"eos_token_id":2,"rms_norm_eps":1e-5,"torch_dtype":"float32"}' > m/config.json
echo '{"version":"1.0","truncation":null,"padding":null,"added_tokens":[{"id":0,"content":"<unk>","single_word":false,"lstrip":false,"rstrip":false,"normalized":false,"special":true},{"id":1,"content":"<s>","single_word":false,"lstrip":false,"rstrip":false,"normalized":false,"special":true},{"id":2,"content":"</s>","single_word":false,"lstrip":false,"rstrip":false,"normalized":false,"special":true}],"normalizer":null,"pre_tokenizer":{"type":"Whitespace"},"post_processor":null,"decoder":null,"model":{"type":"WordLevel","vocab":{"<unk>":0,"<s>":1,"</s>":2,"a":3},"unk_token":"<unk>"}}' > m/tokenizer.json
echo '{"tokenizer_class":"PreTrainedTokenizerFast","bos_token":"<s>","eos_token":"</s>","unk_token":"<unk>","chat_template":"{{ messages[0].content }}"}' > m/tokenizer_config.json
# --- the host: only the FIPS provider and the base provider
MD=$(openssl version -m | sed 's/.*"\(.*\)"/\1/'); openssl fipsinstall -module "$MD/fips.so" -out /etc/ssl/fipsmodule.cnf > /dev/null 2>&1
printf 'openssl_conf = i\n.include /etc/ssl/fipsmodule.cnf\n[i]\nproviders = p\nalg_section = a\n[p]\nfips = fips_sect\nbase = b\n[b]\nactivate = 1\n[a]\ndefault_properties = fips=yes\n' > /etc/ssl/openssl.cnf
echo "the host allows: $(openssl list -providers | sed -n 's/ *name: //p' | paste -sd,)"
cat > s.py <<'P'
import ssl,socket
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('c.pem','k.pem'); s=socket.create_server(('127.0.0.1',8443))
while True:
    a,_=s.accept()
    try: c.wrap_socket(a,server_side=True).close()
    except Exception: pass
P
ask() { r=$(OPENSSL_CONF=$T/open.cnf timeout 10 openssl s_client -connect 127.0.0.1:8443 -tls1_3 "$@" < /dev/null 2>&1); echo "$r" | grep -q 'Cipher is TLS_' && echo "accepted ($(echo "$r" | sed -n 's/.*Cipher is //p' | head -n 1), $(echo "$r" | sed -n 's/^Negotiated TLS1.3 group: //p;s/^Peer Temp Key: //p' | head -n 1))" || echo "refused"; }
try() { name=$1; shift; "$@" > s.log 2>&1 & p=$!; up=no; for k in $(seq 40); do (echo > /dev/tcp/127.0.0.1/8443) 2> /dev/null && up=yes && break; kill -0 $p 2> /dev/null || break; sleep .25; done
  if [ $up = no ]; then echo "$name | DOES NOT START: $(sed 's/\x1b\[[0-9;]*m//g' s.log | grep -i 'error\|ciphers' | tail -n 1 | cut -c1-200)"; else echo "$name | no wish: $(ask) | only ChaCha20-Poly1305: $(ask -ciphersuites TLS_CHACHA20_POLY1305_SHA256) | only X25519: $(ask -groups X25519)"; fi; kill $p 2> /dev/null; wait $p 2> /dev/null; sleep .3; }
echo; try "Debian's Python" python3 s.py; try "Python of uv" "$UV" s.py; try "Python of uv, OPENSSL_MODULES set" env OPENSSL_CONF=/etc/ssl/openssl.cnf OPENSSL_MODULES="$MD" "$UV" s.py
for i in 1 2; do n=$(cat b$i/name); R="$T/b$i/vllm-rs render $T/m --host 127.0.0.1 --port 8443 --ssl-certfile c.pem --ssl-keyfile k.pem --max-model-len 128"
  try "Rust frontend $n" $R; try "Rust frontend $n, only OPENSSL_CONF" env OPENSSL_CONF=/etc/ssl/openssl.cnf $R; try "Rust frontend $n, both variables" env OPENSSL_CONF=/etc/ssl/openssl.cnf OPENSSL_MODULES="$MD" $R; done
