<div align="center">

# SOC automation toolkit

**Workflows and scripts from my work as a SOC analyst: Wazuh, DFIR-IRIS, n8n, Python, PowerShell and Bash.**

**[My website](https://krishpatel-soc.vercel.app)** &nbsp;·&nbsp; **[Case studies](https://krishpatel-soc.vercel.app/work)** &nbsp;·&nbsp; **[Resume](https://krishpatel-soc.vercel.app/Krish-Patel-Resume.pdf)** &nbsp;·&nbsp; **[LinkedIn](https://www.linkedin.com/in/krish-patel-b25ba51b8)**

</div>

This repository and [my website](https://krishpatel-soc.vercel.app) belong together. The code is here. The website explains each project step by step, with 3D scenes, in words that do not need a security background.

## Projects

<table>
<tr>
<td width="42%" valign="middle">
<a href="https://krishpatel-soc.vercel.app/work/vulnerability-cases"><picture><source media="(prefers-color-scheme: light)" srcset=".github/readme/thumb-vulnerability-cases-manga.webp"><img src=".github/readme/thumb-vulnerability-cases-green.webp" width="100%" alt=""></picture></a>
</td>
<td valign="middle">
<b>Vulnerability workflow</b><br><br>
Reads vulnerability findings from Wazuh, opens one DFIR-IRIS case for each vulnerable package, and keeps that case up to date.<br><br>
<sub>Release candidate, not used in production.</sub><br><br>
<code>n8n</code> <code>Wazuh</code> <code>DFIR-IRIS</code><br><br>
<a href="vulnerability-workflow/"><b>Code</b></a> &nbsp;·&nbsp; <a href="https://krishpatel-soc.vercel.app/work/vulnerability-cases"><b>Case study</b></a>
</td>
</tr>
<tr>
<td width="42%" valign="middle">
<a href="https://krishpatel-soc.vercel.app/work/kpi-extractor"><picture><source media="(prefers-color-scheme: light)" srcset=".github/readme/thumb-kpi-extractor-manga.webp"><img src=".github/readme/thumb-kpi-extractor-green.webp" width="100%" alt=""></picture></a>
</td>
<td valign="middle">
<b>KPI extractor</b><br><br>
Collects the monthly security numbers of one client from Wazuh, checks that no other client's data got in, and writes an Excel file and a text summary.<br><br>
<code>Python</code> <code>Wazuh</code><br><br>
<a href="kpi-extractor/"><b>Code</b></a> &nbsp;·&nbsp; <a href="https://krishpatel-soc.vercel.app/work/kpi-extractor"><b>Case study</b></a>
</td>
</tr>
<tr>
<td width="42%" valign="middle">
<a href="https://krishpatel-soc.vercel.app/work/browser-policy"><picture><source media="(prefers-color-scheme: light)" srcset=".github/readme/thumb-browser-policy-manga.webp"><img src=".github/readme/thumb-browser-policy-green.webp" width="100%" alt=""></picture></a>
</td>
<td valign="middle">
<b>Browser policy for macOS</b><br><br>
Limits Google sign-in to the company's own accounts. It looks before it changes, checks every value it wrote, and can be undone.<br><br>
<code>Bash</code> <code>macOS</code><br><br>
<a href="browser-policy-macos/"><b>Code</b></a> &nbsp;·&nbsp; <a href="https://krishpatel-soc.vercel.app/work/browser-policy"><b>Case study</b></a>
</td>
</tr>
<tr>
<td width="42%" valign="middle">
<a href="https://krishpatel-soc.vercel.app/work/cis-hardening"><picture><source media="(prefers-color-scheme: light)" srcset=".github/readme/thumb-cis-hardening-manga.webp"><img src=".github/readme/thumb-cis-hardening-green.webp" width="100%" alt=""></picture></a>
</td>
<td valign="middle">
<b>CIS hardening</b><br><br>
14 scripts that compare Windows, Linux and macOS with CIS benchmark settings. They check first, show what they would do, and hold back the risky changes.<br><br>
<sub>Read through, not run on any system yet.</sub><br><br>
<code>PowerShell</code> <code>Bash</code><br><br>
<a href="cis-hardening/"><b>Code</b></a> &nbsp;·&nbsp; <a href="https://krishpatel-soc.vercel.app/work/cis-hardening"><b>Case study</b></a>
</td>
</tr>
<tr>
<td width="42%" valign="middle">
<a href="https://krishpatel-soc.vercel.app/work/vpn-routes"><picture><source media="(prefers-color-scheme: light)" srcset=".github/readme/thumb-vpn-routes-manga.webp"><img src=".github/readme/thumb-vpn-routes-green.webp" width="100%" alt=""></picture></a>
</td>
<td valign="middle">
<b>VPN routes</b><br><br>
Sends only the listed work sites through a split-tunnel VPN. Everything else stays on the normal connection.<br><br>
<code>Bash</code> <code>macOS</code><br><br>
<a href="vpn-routes/"><b>Code</b></a> &nbsp;·&nbsp; <a href="https://krishpatel-soc.vercel.app/work/vpn-routes"><b>Case study</b></a>
</td>
</tr>
</table>

## Before you run anything

- These are cleaned copies. Every address, domain, group name and account is a placeholder. Put in your own.
- Passwords are never stored in the code. The scripts read them from environment variables or ask for them.
- Try everything on a test system first. Each folder has its own README with the steps and the limits.

## Privacy

No client names, client data, internal addresses or credentials belong in this repository. If you find any, please follow [SECURITY.md](SECURITY.md).

## License

No license has been chosen yet, so the usual copyright rules apply: you can read the code here, but reuse needs my permission.
