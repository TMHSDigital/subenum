---
layout: default
title: Docker Usage
---

# Docker Usage Guide for subenum

This guide explains how to use `subenum` with Docker for a containerized subdomain enumeration setup.

## Prerequisites

- Docker installed on your system
- Docker Compose (optional, for easy management)

## Pulling the published image

Releases from v0.8.0 onward publish a multi-arch (`linux/amd64`, `linux/arm64`) image to the GitHub Container Registry, with build provenance attached. Tags follow the release: `X.Y.Z`, `X.Y`, and `latest` for the newest non-prerelease.

```bash
docker run --rm ghcr.io/tmhsdigital/subenum:latest -version
docker run --rm -v "$(pwd)/data:/data" ghcr.io/tmhsdigital/subenum:latest -w /data/wordlist.txt example.com
```

Verify provenance with `gh attestation verify oci://ghcr.io/tmhsdigital/subenum:latest --repo TMHSDigital/subenum --signer-workflow TMHSDigital/subenum/.github/workflows/go.yml`; for a version tag, add `--source-ref refs/tags/v<version>`.

To serve AI agents from the image with [`subenum mcp`](mcp.html){% include unreleased.html command="mcp" %}, keep standard input open with `-i`, since the protocol runs over it; an MCP client configuration then uses `docker` as its command with these arguments:

```bash
docker run -i --rm ghcr.io/tmhsdigital/subenum:latest mcp -allow example.com
```

## Building the Docker Image

### Using docker build

```bash
# Clone the repository (if you haven't already)
git clone https://github.com/TMHSDigital/subenum.git
cd subenum

# Build the Docker image
docker build -t subenum .
```

### Using make

If you have Make installed, you can use the provided Makefile:

```bash
make docker-build
```

## Running subenum with Docker

### Basic Usage

```bash
# Run subenum with a wordlist in the data directory
docker run --rm -v $(pwd)/data:/data subenum -w /data/wordlist.txt example.com
```

### Using Docker Compose

The project includes a `docker-compose.yml` file for easier management:

```bash
# Start container with the default configuration (simulation, no DNS traffic)
docker compose up

# Run with custom parameters
docker compose run --rm subenum -w /data/custom-wordlist.txt -v -t 200 yourdomain.com
```

## Volume Mounting

The Docker container is configured with a volume mount point at `/data`. This allows you to:

1. Use your own wordlists
2. Save output from the container to your host system

Example of mounting a custom directory:

```bash
docker run --rm -v /path/to/your/files:/data subenum -w /data/your-wordlist.txt -v target.com
```

## Docker Environment Structure

The image is distroless static nonroot (`USER nonroot`).

- `/usr/local/bin/subenum`: The main executable (ENTRYPOINT)
- `/home/nonroot/examples/`: Example files and wordlists from the repository
- `/data/`: Mount point for your custom files

### Saving Results to a File

Use `-o` to write discovered subdomains to a file on the host via the `/data` volume:

```bash
docker run --rm -v $(pwd)/data:/data subenum \
  -w /data/wordlist.txt \
  -o /data/results.txt \
  example.com
```

The image runs as the unprivileged `nonroot` user (uid 65532). If it cannot write to the mounted directory, add `--user $(id -u):$(id -g)` (see [File Permission Problems](#file-permission-problems)).

### Using Multiple Attempts for Unreliable Networks

The `-attempts` flag sets the total DNS resolution attempts per subdomain:

```bash
docker run --rm -v $(pwd)/data:/data subenum \
  -w /data/wordlist.txt \
  -attempts 3 \
  -timeout 2000 \
  example.com
```

### Safe Simulation Mode

Test the tool without making any real DNS queries:

```bash
docker run --rm subenum \
  -simulate \
  -hit-rate 20 \
  -w /home/nonroot/examples/sample_wordlist.txt \
  example.com
```

Or via Make:

```bash
make docker-simulate
```

## Troubleshooting

### DNS Resolution Issues

If you're experiencing DNS resolution problems in the container:

```bash
# Try using a different DNS server
docker run --rm -v $(pwd)/data:/data subenum -w /data/wordlist.txt -dns-server 1.1.1.1:53 example.com
```

### File Permission Problems

If you encounter permission issues with mounted volumes:

```bash
# Run the container with your user ID
docker run --rm -v $(pwd)/data:/data --user $(id -u):$(id -g) subenum -w /data/wordlist.txt example.com
```

## Security Notes

Remember that `subenum` is provided for educational and legitimate security testing purposes only. All the ethical guidelines and legal restrictions from the main project apply equally when using the Docker version.

Always ensure you have explicit permission to scan any domain. 