# Publishing ARPGuard to GitHub

The repository has been initialized locally and the initial commit is in place.
No remote has been added and no credentials are stored. Choose one of the two
options below to publish it to GitHub.

## Suggested repository settings

- **Name:** `arpguard`
- **Visibility:** Public
- **Description:**
  > ARPGuard — offline, stdlib-only Python detector for ARP spoofing / LAN MITM from `arp -a` and CSV snapshots (4 detection heuristics, 78 tests, CI).
- **Topics / tags:** `cybersecurity`, `arp-spoofing`, `mitm`, `network-security`, `python`, `blue-team`, `detection`

---

## Option A — GitHub CLI (recommended)

Requires the [GitHub CLI](https://cli.github.com/) (`gh`) to be installed and
authenticated (`gh auth login`). From the project root:

```bash
gh repo create arpguard --public --source=. --remote=origin --push \
  --description "ARPGuard — offline, stdlib-only Python detector for ARP spoofing / LAN MITM from arp -a and CSV snapshots (4 detection heuristics, 78 tests, CI)."
```

This creates the public repo, adds it as `origin`, and pushes `main` in one step.

After pushing, add the suggested topics:

```bash
gh repo edit --add-topic cybersecurity,arp-spoofing,mitm,network-security,python,blue-team,detection
```

---

## Option B — Plain git

1. On GitHub, create a new **empty** public repository named `arpguard`
   (do **not** initialize it with a README, .gitignore, or license).
2. From the project root, add the remote and push:

```bash
git remote add origin https://github.com/<your-username>/arpguard.git
git push -u origin main
```

Then set the description and topics from the repository's **Settings** /
**About** section on GitHub, using the suggested values above.
