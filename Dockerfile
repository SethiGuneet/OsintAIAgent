FROM python:3.12-slim

LABEL maintainer="Guneet Singh"
LABEL description="OSINT tools: SpiderFoot, Maryam, Amass"

RUN apt-get update && apt-get install -y \
    build-essential \
    python3-dev \
    libffi-dev \
    libssl-dev \
    libxml2-dev \
    libxslt1-dev \
    curl \
    unzip \
    git \
    golang-go \
    && rm -rf /var/lib/apt/lists/*


# Add go binaries to Path
ENV PATH="/root/go/bin:${PATH}"

# Subfinder
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest

COPY . /app
WORKDIR /app
RUN pip install --no-cache-dir -r requirements.txt

ENTRYPOINT [ "python", "alive.py" ]