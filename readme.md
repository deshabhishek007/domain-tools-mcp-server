# Domain Tools MCP Server

![Python](https://img.shields.io/badge/python-3.13%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-deshabhishek007-domain-tools-mcp-server-02ec5061/badge.svg)](https://www.tensorblock.co/mcp/servers/github-deshabhishek007-domain-tools-mcp-server-02ec5061)


Lets Claude, Cursor and other AI assistants look up a domain's registration and DNS records, and check its DNS for problems.

It runs on your computer and needs no API key. Lookups go straight to the public WHOIS, RDAP and DNS servers.

## What you can ask

- "When does example.com expire?"
- "Which name servers does example.com use?"
- "Show me the MX and TXT records for example.com."
- "Is anything wrong with the DNS of example.com?"

## Install

Python 3.13 or newer is recommended.

```bash
git clone https://github.com/deshabhishek007/domain-tools-mcp-server.git
cd domain-tools-mcp-server
python3 -m venv domain-tools-env
domain-tools-env/bin/pip install -r requirements.txt
```

## Connect it to your assistant

Your assistant starts the server when it needs it, so you never run it yourself.

### Claude Code

Run this from the `domain-tools-mcp-server` folder:

```bash
claude mcp add --scope user domain-tools -- "$PWD/domain-tools-env/bin/python" "$PWD/domain_tools_server.py"
```

### Claude Desktop, Cursor and others

Add this to the app's MCP configuration file with your own paths, then restart the app:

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

VS Code uses `servers` instead of `mcpServers`.

## Tools

| Tool | What it returns |
|---|---|
| `whois_lookup` | Registrar, name servers, status, important dates and days until expiry |
| `dns_records` | A, AAAA, MX, NS, TXT, CNAME and SOA records, or only the types in `record_types` |
| `dns_health_check` | `HEALTHY`, `WARNING` or `CRITICAL`, with the reasons. Also covers SPF, DMARC and DNSSEC |
| `domain_analysis` | All three of the above in one report |

Every tool takes a `domain`, which can also be a full URL. If a lookup fails, the tool returns an error that says why.

## Troubleshooting

- **The server doesn't start:** run the `pip install` step again. Don't upgrade `mcp` on its own, because this server needs version 1.x and doesn't start with 2.x.
- **DNS lookups time out:** the server uses your system's DNS settings. If only domains with many TXT records fail, your router may not answer DNS over TCP. Try a public DNS server such as `1.1.1.1`.
- **WHOIS details are missing:** some registries hide them or limit how often you can ask.

## Contributing

Issues and pull requests are welcome. Run the tests before you send a change; they don't need a network connection:

```bash
domain-tools-env/bin/python -m unittest
```

## Credits and license

Made by [Abhishek Deshpande](https://github.com/deshabhishek007) with [dnspython](https://www.dnspython.org/), [python-whois](https://pypi.org/project/python-whois/), [httpx](https://www.python-httpx.org/) and the [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk). Released under the [MIT License](LICENSE).
