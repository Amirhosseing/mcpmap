# Comparison and scope

MCPMap is a scope-limited inventory and exposure-analysis tool for MCP, A2A and OAuth endpoints. It is not a general internet scanner or vulnerability exploitation framework.

| Tool | Primary focus | Relationship |
|---|---|---|
| [Nmap](https://nmap.org/) | General network discovery and port/service enumeration | Different scope. MCPMap plans candidate AI endpoints and performs only documented read-only protocol/metadata probes with explicit authorization gates. |
| [httpx](https://github.com/projectdiscovery/httpx) | General HTTP probing and technology inspection | Complementary for authorized assessments; MCPMap adds MCP/A2A-specific semantics, baseline diffs and its audit log. |
| [Shodan](https://www.shodan.io/) / [Censys](https://censys.com/) | Internet-wide passive observation/search | Potential import sources, not replacements for a local scoped inventory. CI uses synthetic exports, not live APIs. |
| Certificate Transparency tooling | Public certificate/log observation | A passive discovery input; CT presence alone does not prove an AI endpoint or an exposure finding. |

Authorization, allowed targets, read-only methods and request limits are defined in [SAFETY](SAFETY.md) and [scope](scope.md). Product capabilities change; consult the adjacent tools' own documentation for current details.
