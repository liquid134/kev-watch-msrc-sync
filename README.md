# kev-watch-msrc-sync

Private helper for KEV Watch (kev.bitsnprints.com). GitHub Actions downloads Microsoft's MSRC CVRF documents (22-33 MB each), keeps Microsoft-issued CVEs, and pushes compact new/changed records to the KEV Watch Worker, which sends Patch Tuesday / out-of-band / newly-exploited alerts to Pro users. The Worker itself can't parse 30 MB on the Cloudflare free plan.

Secret: `MSRC_PUSH_TOKEN` (same value as the Worker secret). Manual run: Actions > msrc-sync > Run workflow (optional doc ID).
