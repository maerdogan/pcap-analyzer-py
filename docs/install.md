# Install

Read the [security section](../README.md#security) first. HTTPS, network isolation and encrypted storage are yours to add.

All installs need an admin password, stored as a hash so it stays out of shell history. Each section below shows how to create it.

Everything below works without internet on the target host once the files are copied there.

## Docker or Podman

Each [release](https://github.com/maerdogan/tcpdump-ai-analyzer-python/releases) has the image on GitHub Container Registry, and the same image as a file for hosts without internet. Take it one of these ways.

From the registry:

```bash
docker pull ghcr.io/maerdogan/pcap-analyzer-py:0.9.0
docker tag ghcr.io/maerdogan/pcap-analyzer-py:0.9.0 pcap-analyzer:0.9.0
```

From the release files, copied to the host:

```bash
sha256sum --check --ignore-missing SHA256SUMS
gunzip -c pcap-analyzer-0.9.0-image-amd64.tar.gz | docker load
```

Or build it yourself:

```bash
docker build -f docker/Containerfile -t pcap-analyzer:0.9.0 .
```

Then create the settings and a password hash:

```bash
cd docker
cp .env.example .env
docker run --rm -it pcap-analyzer:0.9.0 pcap-analyzer hash-password
```

Put the hash in `.env` in single quotes, as `PCAP_ANALYZER_ADMIN_PASSWORD_HASH='...'`, and start it. The hash is optional: without it the first sign-in is `admin` / `admin`. At the first start the app takes it over into the data folder and logs a warning, so you can remove it from `.env` afterwards:

```bash
docker compose up -d --no-build
```

Compose publishes port 8000 on localhost only, so put an HTTPS proxy in front of it. Set `PCAP_ANALYZER_PORT` in `.env` to use another port. To serve HTTPS directly, mount a certificate, add `--cert` and `--key` to the command, and set `PCAP_ANALYZER_BEHIND_PROXY=0`.

Compose limits the app to 2 CPUs, 4 GiB of memory, 256 processes and 3 GiB in `/tmp`. `/tmp` is memory there. An upload waits in a private folder inside the data folder, where it is joined and encrypted before the analysis reads it. Captures over 100 MB are read in parts of whole connections, so a 1 GB capture peaked near 700 MiB and took under 3 minutes. One very large connection is never split, so a capture that is mostly one connection still needs memory in proportion to its size. Raise the limits if you raise `PCAP_ANALYZER_MAX_JOBS`.

## Kubernetes

Push the image to your internal registry, then set the image and host names in `kubernetes/generic/`. Create the password hash on any machine with the image:

```bash
docker run --rm -it pcap-analyzer:0.9.0 pcap-analyzer hash-password
```

```bash
kubectl create namespace pcap-analyzer
kubectl -n pcap-analyzer create secret generic pcap-analyzer-admin --from-literal=password-hash='PASTE_HASH_HERE'
kubectl apply -k kubernetes/generic
```

Keep one replica: sessions and running jobs live in memory. The Ingress annotations assume ingress-nginx. Other controllers need their own upload limit of at least 1100 MB. `kubernetes/vks` is an example overlay for F5 NGINX Ingress Controller, which uses `nginx.org` annotations.

`kubernetes/generic/networkpolicy.yaml` lets only the namespace `ingress-nginx` reach port 8000, and gives the pod no way out. If your controller runs in another namespace, change the name there, or the app becomes unreachable. It works only where the network plugin enforces policies, and `kubernetes/vks` does not include it.

To use it without an Ingress:

```bash
kubectl -n pcap-analyzer port-forward deploy/pcap-analyzer 8000:8000
```

With Helm, create the same Secret first, then install the chart. `kubernetes/helm/pcap-analyzer/values.yaml` lists the image, storage, Ingress, Gateway and NetworkPolicy settings:

```bash
helm install pcap-analyzer kubernetes/helm/pcap-analyzer -n pcap-analyzer --set image.repository=REGISTRY/pcap-analyzer,image.tag=VERSION
```

In a pod the default seccomp profile refuses namespaces, so tshark runs with Linux Landlock instead, which keeps it away from other analyses. It has no network limit there, and `-n` means it makes no lookups. A kernel without Landlock leaves only the CPU and file size limits.

## Linux server without sudo

[linux-glibc2.26-server](../linux-glibc2.26-server/README.md) runs the app as a normal user from one folder, with Python, its packages and tshark included. It needs no Docker, systemd or internet. For glibc 2.17, such as CentOS 7, use [linux-glibc2.17-server](../linux-glibc2.17-server/README.md).

## Linux server with systemd

Needs Python 3.11+ and tshark 4.0+. Build a package set on a machine with internet and the same OS:

```bash
pip wheel . -w wheels
```

On the target host:

```bash
sudo python3 -m venv /opt/pcap-analyzer
sudo /opt/pcap-analyzer/bin/pip install --no-index --find-links wheels ai-pcap-analyzer-py-fastapi-htmx
sudo useradd --system pcap-analyzer
sudo install -d -o pcap-analyzer -m 700 /var/lib/pcap-analyzer
sudo install -m 600 docker/.env.example /etc/pcap-analyzer.env
/opt/pcap-analyzer/bin/pcap-analyzer hash-password
```

Edit `/etc/pcap-analyzer.env`: put the hash in `PCAP_ANALYZER_ADMIN_PASSWORD_HASH`, in single quotes, and set `PCAP_ANALYZER_BEHIND_PROXY=0` when the app serves HTTPS itself. The unit expects a certificate, so add one or change the unit:

```bash
sudo install -d -g pcap-analyzer -m 750 /etc/pcap-analyzer
sudo install -m 644 cert.pem /etc/pcap-analyzer/cert.pem
sudo install -g pcap-analyzer -m 640 key.pem /etc/pcap-analyzer/key.pem
```

Then start it:

```bash
sudo cp linux-glibc2.26-server/pcap-analyzer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pcap-analyzer
```

The unit runs as the user `pcap-analyzer` with no capabilities and a private `/tmp`, and limits the service to 2 CPUs, 2 GiB of memory and 256 tasks. On Ubuntu, AppArmor lets tshark read only `/tmp`, so the app copies captures there during analysis. It removes them afterward.

## Check an install

`tools/smoke.py` signs in, uploads a capture, opens every page, downloads each export, deletes the analysis and signs out. It stops at the first failure and needs only Python. Use a capture with plain HTTP traffic.

```bash
read -rs PCAP_ANALYZER_SMOKE_PASSWORD && export PCAP_ANALYZER_SMOKE_PASSWORD
python3 tools/smoke.py http://127.0.0.1:8000 capture.pcap
```

With a self-signed certificate, add `--cafile cert.pem`. On a server with only `linux-glibc2.26-server`, run it with `runtime/python/bin/python3`.

`tools/check_install.sh` follows this guide from start to finish and then runs that walk. CI uses it for Compose, systemd, and the Linux folder on Ubuntu 18.04, Rocky Linux 8 and openSUSE Leap 15.0.

## Settings

An admin can change some of these online on **Settings → Application settings**: `PCAP_ANALYZER_TTL_DAYS`, `PCAP_ANALYZER_MAX_SIZE_MB`, `PCAP_ANALYZER_ANALYSIS_TIMEOUT_S`, `PCAP_ANALYZER_KEEP_CAPTURE`, `PCAP_ANALYZER_TSHARK`, `PCAP_ANALYZER_MERGECAP`, `PCAP_ANALYZER_OPENCODE`, `PCAP_ANALYZER_GEOIP_DIR`, `PCAP_ANALYZER_HEALTH_PATHS`, `PCAP_ANALYZER_CLIENT_IP_HEADER`, `PCAP_ANALYZER_REQUEST_ID_HEADER` and `PCAP_ANALYZER_AUDIT_STDOUT`. A value saved there wins over the environment variable and takes effect at once, without a restart; an emptied one gives the environment or the default back. The values are kept encrypted in `app_settings.json` in the data folder, so while the data is locked after a restart the environment applies. Every change is in the activity log. The data folder, the setup admin, the secrets and `PCAP_ANALYZER_MAX_JOBS` stay in the environment.

| Variable | Default | Meaning |
|---|---|---|
| `PCAP_ANALYZER_ADMIN_USER` | `admin` | Name of the setup admin, who opens the encrypted data after every restart. Other users are made in the app under **Settings → Users** |
| `PCAP_ANALYZER_ADMIN_PASSWORD_HASH` | | A first password for the setup admin, as a hash from `pcap-analyzer hash-password`. Optional |
| `PCAP_ANALYZER_ADMIN_PASSWORD` | | A first password in plain text, as the alternative. Optional. With neither set, or with the password `admin` or one under 12 characters, the first sign-in is `admin` / `admin` or that password, and every page asks for a new password first. Either is taken over once into `.admin-password.json` in the data folder, with a warning in the log to remove it from the settings, and is ignored from then on. Once the master key is set, that file is deleted: the admin password then only unwraps the admin key of the encrypted data folder |
| `PCAP_ANALYZER_LDAP_CA_FILE` | | Certificates to trust for an `ldaps://` server signed by a private CA. Without it the system's trusted certificates are used |
| `PCAP_ANALYZER_BEHIND_PROXY` | `0` | `1` when an HTTPS proxy is in front |
| `PCAP_ANALYZER_HSTS_S` | `31536000` | How long browsers must use HTTPS, sent whenever HTTPS is on. `0` tells them to stop. Applies to the host name on every port |
| `PCAP_ANALYZER_REQUEST_ID_HEADER` | `x-request-id` | Header that follows a request through proxies. `traceparent` is read when it is absent |
| `PCAP_ANALYZER_CLIENT_IP_HEADER` | `x-forwarded-for,x-real-ip,true-client-ip,x-client-ip,client-ip,forwarded` | Headers that carry the original client, comma separated, tried in order. A PROXY protocol header is used when none has one. A NetScaler adds its own with *Client IP header* on the service |
| `PCAP_ANALYZER_HEALTH_PATHS` | | More health check paths, comma separated, besides `/healthz`, `/ready`, `/actuator/health` and the like. Requests to them are marked as health checks |
| `PCAP_ANALYZER_MERGECAP` | `mergecap` | Program that joins parts of a capture |
| `PCAP_ANALYZER_SANDBOX` | on where possible | `0` stops running tshark in its own namespaces |
| `PCAP_ANALYZER_TRUSTED_PROXIES` | | Proxy addresses or networks whose forwarded headers are believed, such as `10.0.0.5,10.1.0.0/16`. When empty, all users behind the proxy share one login lockout |
| `PCAP_ANALYZER_WORKDIR` | `~/.local/share/pcap-analyzer` | The data folder: captures, results, users, settings, the activity log and the encryption keys, all encrypted once the master key is set. Uploads and running analyses use private `.tmp-` folders in it. Back it up together with the master key |
| `PCAP_ANALYZER_MAX_SIZE_MB` | `1000` | Largest accepted capture. Captures over 100 MB are read in parts of whole connections |
| `PCAP_ANALYZER_TTL_DAYS` | `7` | An analysis nobody opened for this many days is deleted, at start and every hour. One never opened counts from its upload |
| `PCAP_ANALYZER_AUDIT_STDOUT` | | `1` prints each activity log line as JSON on standard output as well, for a log collector or SIEM |
| `PCAP_ANALYZER_MAX_JOBS` | `2` | Analyses running at once |
| `PCAP_ANALYZER_KEEP_CAPTURE` | `1` | Keep the capture for PCAP export, `0` to delete it after analysis. The Statistics tab, TCP graphs, Flow Graph, Follow Stream and Export Objects read the kept capture, so they need `1` |
| `PCAP_ANALYZER_GEOIP_DIR` | none | A folder of MaxMind GeoLite2 `.mmdb` files. IP endpoints then show their country and AS number |
| `PCAP_ANALYZER_LANGUAGE` | `tr` | Default language: `tr`, `en`, `de` or `es`. Each user can choose another in the app |
| `PCAP_ANALYZER_ANALYSIS_TIMEOUT_S` | `600` | Longest analysis in seconds, `0` for no limit |
| `PCAP_ANALYZER_OPENCODE` | | Path of the opencode program for the AI settings (a preview until 1.0.0), when it is not on the PATH or in `~/.local/bin`. Everything else works without it. |
| `OPENCODE_CONFIG` | | opencode's own setting: a shared opencode configuration file, such as one that defines the company's LLM provider. The configuration saved under Settings → AI wins where both set the same key. The model must start with a provider id defined in the configuration (`corp/<model>` for a provider named `corp`); saving checks this when the saved configuration has providers. |
| `PCAP_ANALYZER_KNOWLEDGE` | | Path of another knowledge file, built with `tools/build_knowledge.py` |
