#!/usr/bin/env bash
# Run by the project owner. Bundles the files teammates need that are not stored in git.
cd "$(dirname "$0")/.." || exit 1
rm -f demo_pack.zip
zip -r demo_pack.zip data/raw/benign/fdroid.apk data/raw/benign/fd_com.ashkanrafiee.libresmsbackup.apk \
    data/synthetic data/bank_registry.json data/official_domains.json models/deploy_gb.pkl sweep_kb.log
ls -lh demo_pack.zip
unzip -l demo_pack.zip | tail -3
