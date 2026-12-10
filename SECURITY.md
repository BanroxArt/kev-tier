# Security

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this repository (Security tab). Please do not open a public issue for it.

In scope: the kevtier package, its CLI and the examples. Out of scope: the KEV catalog and Vulnrichment data themselves; report errors in those to CISA.

Things worth a private report:

- An input that makes kev-tier give a later tier or due date than Table 1 allows for the facts in the file.
- A crafted inventory, KEV file or Vulnrichment record that makes the parser hang or use unbounded memory.
- `fetch` writing outside the directory it was given, or replacing a good local file with a bad download.
