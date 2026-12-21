# Docker for Security Labs

Containers give a security home lab fast, disposable environments: spin up a vulnerable web app
or a tool image in seconds, use it, then throw it away. They're a convenient complement to full
VMs, but a very different isolation model.

> Containers share the host kernel — weaker isolation than a VM. Don't rely on Docker alone to
> contain real malware; use an isolated VM for that. Keep lab containers on an isolated Docker
> network, never exposed to a production LAN, without explicit authorization.

Commands below assume Docker Desktop or Docker Engine is already installed.

---

## 1. Why containers matter for security work

### Containers vs VMs for lab isolation
- **What it does:** A container packages an app and its dependencies but shares the host's kernel;
  a VM virtualizes an entire separate OS and kernel.
- **Use case:** Containers are ideal for fast, disposable tool environments — running Kali tools,
  or a vulnerable web app like DVWA or Juice Shop — without the overhead of booting a full VM.
- **Example:** `docker run -d -p 3000:3000 bkimminich/juice-shop` starts a vulnerable app in
  seconds, versus minutes to boot and configure an equivalent VM.
- **Explain:** Because the kernel is shared, a container escape can reach the host directly in a
  way a VM escape cannot. Use containers for convenience and quick engagements; use a VM when the
  thing you're running is untrusted (malware, unknown binaries) and isolation is the priority.

---

## 2. Checking your Docker install

### `docker version`
- **What it does:** Shows the installed client and server (daemon) versions.
- **Example:**
  ```bash
  docker version
  ```
- **Explain:** Confirms the Docker daemon is actually running and reachable, not just that the CLI
  is installed.

### `docker info`
- **What it does:** Shows daemon-level details: number of containers/images, storage driver,
  resource limits.
- **Example:**
  ```bash
  docker info
  ```
- **Explain:** Useful for a quick sanity check before starting a lab session, especially on a
  resource-constrained laptop.

---

## 3. Running containers

### `docker run` (detached, interactive, ports, volumes)
- **What it does:** Creates and starts a container from an image.
- **Use case:** Launching a tool or a vulnerable app for a lab session.
- **Example:**
  ```bash
  docker run -d -it -p 8080:80 -v $(pwd)/data:/data --name labapp nginx
  ```
- **Explain:** `-d` runs detached (background). `-it` allocates an interactive TTY (for a shell).
  `-p 8080:80` maps host port 8080 to container port 80. `-v $(pwd)/data:/data` mounts a host
  folder into the container. `--name` gives it a friendly name instead of a random one.

### `docker ps`
- **What it does:** Lists running containers.
- **Example:**
  ```bash
  docker ps -a
  ```
- **Explain:** `-a` includes stopped containers too, useful for finding a container you forgot to
  clean up.

### `docker stop` / `docker rm`
- **What it does:** Stops a running container, or removes a stopped one.
- **Example:**
  ```bash
  docker stop labapp && docker rm labapp
  ```
- **Explain:** A container isn't fully gone until `rm`'d — `stop` just halts its process.

---

## 4. Images

### `docker pull` / `docker images`
- **What it does:** Downloads an image from a registry, or lists images already on disk.
- **Example:**
  ```bash
  docker pull bkimminich/juice-shop
  docker images
  ```
- **Explain:** Pulling in advance avoids delays during a timed lab exercise or CTF.

### `docker build` — a minimal Dockerfile
- **What it does:** Builds a custom image from a `Dockerfile`.
- **Use case:** Packaging a custom tool or script into a reusable, disposable lab image.
- **Example:**
  ```dockerfile
  FROM kalilinux/kali-rolling
  RUN apt-get update && apt-get install -y nmap
  WORKDIR /tools
  CMD ["bash"]
  ```
  Build it with: `docker build -t mini-kali .`
- **Explain:** `FROM` sets the base image. `RUN` executes a command at build time (here, installing
  `nmap`). `WORKDIR` sets the default directory. `CMD` is the default command when the container
  starts. `-t mini-kali` tags the resulting image with a name.

### `docker rmi`
- **What it does:** Removes an image from local disk.
- **Example:**
  ```bash
  docker rmi mini-kali
  ```
- **Explain:** Fails if a container still references the image — remove the container first.

---

## 5. Running common security tools via Docker

### Vulnerable app container (Juice Shop)
- **What it does:** Runs OWASP Juice Shop, a deliberately vulnerable web app, in one command.
- **Use case:** Practicing web app testing techniques (XSS, IDOR, SQLi) without installing anything
  on the host.
- **Example:**
  ```bash
  docker run -d -p 3000:3000 bkimminich/juice-shop
  ```
- **Explain:** Browse to `http://localhost:3000` once it's running. Tear it down and re-run for a
  clean state between attempts.

### Tool container (nmap)
- **What it does:** Runs a scanning tool from a container instead of installing it locally.
- **Use case:** Quick, disposable tooling for a one-off engagement without polluting the host with
  dependencies.
- **Example:**
  ```bash
  docker run --rm instrumentisto/nmap -sV 10.0.0.0/24
  ```
- **Explain:** `--rm` automatically deletes the container once it exits, since you only need the
  output. This pattern is convenient for engagements where you want the tool available instantly
  and gone afterward.

---

## 6. Networking

### `docker network ls` / `create` / `inspect`
- **What it does:** Lists, creates, and inspects Docker networks.
- **Use case:** Isolating a lab's attacker/victim containers from the host's real LAN.
- **Example:**
  ```bash
  docker network create --driver bridge lab-net
  docker run -d --network lab-net --name victim bkimminich/juice-shop
  ```
- **Explain:** `docker network inspect lab-net` shows which containers are attached and their IPs.

### Bridge vs host vs none drivers
- **What it does:** `bridge` (the default) gives each container its own virtual network connected
  via NAT; `host` shares the host's network stack directly; `none` disables networking entirely.
- **Use case:** For containers running untrusted or exploit code, `none` or a dedicated isolated
  `bridge` network keeps traffic from reaching the host's real network.
- **Example:**
  ```bash
  docker run --network none --rm suspicious-tool
  ```
- **Explain:** Avoid `--network host` for anything untrusted — it removes Docker's network
  isolation entirely, putting the container directly on the host's interfaces.

---

## 7. Docker Compose basics

### Minimal `docker-compose.yml` — vulnerable app + database
- **What it does:** Defines multiple containers and their relationships in one file.
- **Use case:** Spinning up a realistic lab target (an app plus its backing database) with one
  command.
- **Example:**
  ```yaml
  services:
    webapp:
      image: bkimminich/juice-shop
      ports:
        - "3000:3000"
      networks:
        - lab
    db:
      image: mysql:8
      environment:
        MYSQL_ROOT_PASSWORD: labpassword
      networks:
        - lab
  networks:
    lab:
      driver: bridge
  ```
- **Explain:** Both services share the `lab` network so they can reach each other by service name
  (`db`), while `ports` only exposes `webapp` to the host.

### `docker compose up` / `down`
- **What it does:** Starts (or stops and removes) every service defined in the compose file.
- **Example:**
  ```bash
  docker compose up -d
  docker compose down
  ```
- **Explain:** `-d` runs detached, matching `docker run -d`. `down` also removes the networks
  Compose created, leaving a clean slate for the next session.

---

## 8. Container security basics for a home lab

### `docker.sock` exposure risk
- **What it does:** The Docker socket (`/var/run/docker.sock`) is the API the daemon listens on;
  mounting it into a container gives that container control over the whole Docker host.
- **Use case:** Understanding this matters because some tool images request this mount — it's a
  common container escape and privilege-escalation path worth knowing even in your own lab.
- **Example:** Avoid `-v /var/run/docker.sock:/var/run/docker.sock` unless you specifically intend
  to grant that container host-level control.
- **Explain:** A container with the socket mounted can create new containers with arbitrary
  mounts — effectively root on the host.

### Running as non-root inside containers
- **What it does:** By default many images run as root inside the container.
- **Use case:** Reduces the impact of a container escape or a vulnerability in the containerized
  app.
- **Example:** In a Dockerfile: `RUN useradd -m labuser` then `USER labuser`
- **Explain:** `USER` switches the effective user for subsequent instructions and the running
  container, so a compromised process doesn't have root inside the container.

### `--privileged` flag risk
- **What it does:** Grants a container nearly all capabilities of the host, including direct
  device access.
- **Use case:** Only use it deliberately when lab-testing container escape techniques — never for
  ordinary tool or app containers.
- **Example:** `docker run --privileged ...` (avoid unless that's specifically the test)
- **Explain:** A `--privileged` container can trivially break out to the host, defeating the point
  of containerizing it in the first place.

### Image scanning concept
- **What it does:** Scans an image's layers for known-vulnerable packages.
- **Use case:** Checking a pulled tool or base image for known CVEs before building on it.
- **Example:** `docker scout cves mini-kali` (or an equivalent scanner such as Trivy)
- **Explain:** Useful hygiene even for lab images — a base image with known vulnerabilities can
  itself become an unintended attack surface.

---

## 9. Cleanup

### `docker system prune`
- **What it does:** Removes stopped containers, unused networks, dangling images, and build cache.
- **Use case:** Reclaiming disk space after a lab session or CTF.
- **Example:**
  ```bash
  docker system prune -a
  ```
- **Explain:** `-a` also removes unused images, not just dangling ones — use without `-a` first if
  unsure what you'll need again.

### `docker volume prune`
- **What it does:** Removes volumes not currently used by any container.
- **Example:**
  ```bash
  docker volume prune
  ```
- **Explain:** Run this after `docker system prune` if a lab database or app stored data in a named
  volume you no longer need.

---

## 10. Accessing a container over SSH (or why you usually shouldn't)

### Prefer `docker exec`, but here's the pattern if a lab needs SSH
- **What it does:** `docker exec -it <container> bash` gets you a shell with no SSH server, keys,
  or exposed port needed - the right tool for almost every case.
- **Example:** `docker exec -it labapp bash`, or if a lab specifically requires SSH-to-container:
  install `openssh-server` in the image, expose the port, then `ssh -p 2222 user@127.0.0.1`
- **Explain:** See [ssh-remote-access.md](ssh-remote-access.md) for the full SSH-to-container
  pattern and when it's actually warranted.
