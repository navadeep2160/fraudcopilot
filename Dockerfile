FROM golang:1.24-bookworm AS inspector
WORKDIR /build
COPY lab/inspect.go .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /guest-inspect inspect.go

FROM python:3.12-slim-bookworm
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 busybox-static linux-image-cloud-amd64 \
    && cp /boot/vmlinuz-*-cloud-amd64 /opt/guest-kernel && chmod 0444 /opt/guest-kernel && rm -rf /var/lib/apt/lists/*
COPY --from=inspector /guest-inspect /opt/guest-inspect
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home --uid 10001 investigator
COPY . .
RUN mkdir -p workspace && chown investigator workspace
ENV PYTHONPATH=/app/src FC_VM_KERNEL=/opt/guest-kernel FC_VM_BUSYBOX=/bin/busybox FC_VM_INSPECTOR=/opt/guest-inspect
USER investigator
CMD ["uvicorn", "fraudcopilot.live.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8765", "--no-access-log"]
