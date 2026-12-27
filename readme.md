# Domain Tools MCP Server

![Python](https://img.shields.io/badge/python-3.13%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A Model Context Protocol (MCP) server for comprehensive domain analysis: WHOIS, DNS records, and DNS health checks.

---

## Table of Contents

1. [Overview](#overview)
2. [Features](#features)
3. [Project Structure](#project-structure)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [Usage](#usage)
7. [API Reference](#api-reference)
8. [Troubleshooting](#troubleshooting)
9. [Tests](#tests)
10. [Security Considerations](#security-considerations)
11. [Support and Contribution](#support-and-contribution)
12. [License](#license)
13. [Acknowledgments](#acknowledgments)

---

## Overview

The Domain Tools MCP Server is a Model Context Protocol (MCP) server that provides comprehensive domain analysis capabilities. It offers tools for WHOIS lookups, DNS record queries, and DNS health checking to help you analyze and monitor domain configurations.

---

## Features

- **WHOIS Information**: Get detailed domain registration data, with RDAP filling in what WHOIS lacks (such as `.dev` and `.app`).
- **DNS Records**: Query various DNS record types (A, AAAA, MX, NS, TXT, CNAME, SOA).
- **DNS Health Checks**: Identify common DNS configuration issues, including missing SPF and DMARC records.
- **Comprehensive Analysis**: Complete domain assessment in one tool.

---

## Project Structure

```
.
├── domain_tools_server.py   # Main server implementation
├── test_domain_tools.py     # Offline tests
├── requirements.txt
├── .gitignore
├── LICENSE
└── readme.md
```

---

## Requirements

- Python 3.13+ (recommended)
- pip (Python package installer)
- Internet connection for DNS/WHOIS queries

---

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/deshabhishek007/domain-tools-mcp-server.git
cd domain-tools-mcp-server
```

### 2. Create a Virtual Environment (Recommended)

```bash
python3 -m venv domain-tools-env
source domain-tools-env/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Verify Installation

```bash
python -c "import mcp, dns.resolver, whois; print('All dependencies installed successfully!')"
```

---

## Usage

The server talks to its client over standard input and output. The client starts it when needed and stops it afterwards, so don't run it as a background service: with no client connected, it exits.

In the examples below, use the full path to the Python inside your virtual environment, so that the dependencies are found.

### Claude Code

```bash
claude mcp add --scope user domain-tools -- /path/to/domain-tools-mcp-server/domain-tools-env/bin/python /path/to/domain-tools-mcp-server/domain_tools_server.py
```

### Claude Desktop, Cursor and other clients

Add this to the client's MCP configuration file:

```json
{
  "mcpServers": {
    "domain-tools": {
      "command": "/path/to/domain-tools-mcp-server/domain-tools-env/bin/python",
      "args": ["/path/to/domain-tools-mcp-server/domain_tools_server.py"]
    }
  }
}
```

VS Code uses the same entry under `servers` instead of `mcpServers`.

### Docker

1. Create a `Dockerfile`:

    ```dockerfile
    FROM python:3.13-slim
    WORKDIR /app
    COPY requirements.txt .
    RUN pip install --no-cache-dir -r requirements.txt
    COPY domain_tools_server.py .
    CMD ["python", "domain_tools_server.py"]
    ```

2. Build it:

    ```bash
    docker build -t domain-tools-mcp .
    ```

3. In the client configuration, use `docker` as the command and `["run", "-i", "--rm", "domain-tools-mcp"]` as the arguments. The `-i` is required: it keeps standard input open.

---

## API Reference

### Available Tools

#### 1. WHOIS Lookup

- **Parameters:**  
  - `domain` (string, required): Domain name to lookup

- **Example Request:**
    ```json
    {
      "tool": "whois_lookup",
      "arguments": {
        "domain": "example.com"
      }
    }
    ```

- **Sample Output:**
    ```json
    {
      "domain": "example.com",
      "registrar": "Example Registrar Inc.",
      "creation_date": "2023-01-15T00:00:00Z",
      "expiration_date": "2025-01-15T00:00:00Z",
      "updated_date": "2024-01-15T00:00:00Z",
      "status": ["clientTransferProhibited"],
      "name_servers": ["ns1.example.com", "ns2.example.com"],
      "days_until_expiry": 215
    }
    ```

#### 2. DNS Records Query

- **Parameters:**  
  - `domain` (string, required): Domain name to query  
  - `record_types` (array, optional): DNS record types to query (default: `["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]`)

- **Example Request:**
    ```json
    {
      "tool": "dns_records",
      "arguments": {
        "domain": "example.com",
        "record_types": ["A", "MX", "NS"]
      }
    }
    ```

#### 3. DNS Health Check

- **Parameters:**  
  - `domain` (string, required): Domain name to analyze

- **Example Request:**
    ```json
    {
      "tool": "dns_health_check",
      "arguments": {
        "domain": "example.com"
      }
    }
    ```

#### 4. Complete Domain Analysis

- **Parameters:**  
  - `domain` (string, required): Domain name to analyze

- **Example Request:**
    ```json
    {
      "tool": "domain_analysis",
      "arguments": {
        "domain": "example.com"
      }
    }
    ```

### Tool Schemas

Each tool follows a JSON schema for input. See the code for full details.

### Response Format

All tools return responses in the following format:
```json
[
  {
    "type": "text",
    "text": "Tool-specific formatted output"
  }
]
```

When a lookup fails, the result has `isError` set to `true` and the text says why.

---

## Troubleshooting

### Common Issues

- **Import Errors:**  
  Run `pip install -r requirements.txt` inside the virtual environment. Don't upgrade `mcp` on its own: this server needs `mcp` 1.x and does not start with 2.x.

- **DNS Resolution Failures:**  
  - Check internet connectivity.
  - Try different DNS servers. The server uses the ones set on your system.
  - If only domains with many TXT records time out, your router's DNS may not answer over TCP. Use a public DNS server such as `1.1.1.1` instead.

- **WHOIS Lookup Failures:**  
  - Some domains may have restricted WHOIS access.
  - Rate limiting may be in effect.

### Debug Mode

Enable debug logging by adding this to your server:

```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

---

## Tests

The tests use fake WHOIS, RDAP and DNS replies, so they need no network:

```bash
python -m unittest
```

---

## Security Considerations

- **Input Validation:** Always validate domain inputs.
- **Rate Limiting:** Implement rate limiting to prevent abuse.
- **Network Security:** Use secure DNS resolvers.
- **Logging:** Log all queries for audit purposes.
- **Access Control:** Implement authentication if needed.

---

## Support and Contribution

- For issues, feature requests, or contributions, please open an issue or pull request on GitHub.
- Contributions are welcome! Please review the troubleshooting section and provide detailed error messages and logs if reporting bugs.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

## Acknowledgments

- [dnspython](https://www.dnspython.org/)
- [python-whois](https://pypi.org/project/python-whois/)
- [pydantic](https://docs.pydantic.dev/)
- [MCP (Model Context Protocol)](https://modelcontextprotocol.io)

---

## Author

- Abhishek Deshpande([@deshabhishek007](https://github.com/deshabhishek007))

---

## Notes

- For more information on MCP, see the [official documentation](https://modelcontextprotocol.io).
