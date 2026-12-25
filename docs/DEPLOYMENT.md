# Optional local Docker packaging

The standard Python installation is the recommended path for Kali. Dockerfile is supplied for the core app only; build it if you have Docker, container image access and package-download access.

```bash
docker build -t mailevidence:1.0 .
docker run --rm --name mailevidence -p 127.0.0.1:8765:8765 --read-only --tmpfs /tmp:rw,nosuid,size=128m --cap-drop ALL --security-opt no-new-privileges -v mailevidence-data:/home/appuser/data mailevidence:1.0
```

Container port mapping deliberately binds to loopback on the host. Do not expose it on the internet. The container runs as a non-root user; named volume preserves data. Docker configuration has not been executed in this environment. The image is not a malware sandbox and does not install optional custom scanners or AI. Offline after the initial build if external integrations are not used.
