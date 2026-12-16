# Migrating a Puppet managed Wazuh 4.x node to 5.0

Wazuh 5.0 cannot be upgraded in place. Data moves with the official migration
tool `wazuh-migrate.sh` (wazuh-installation-assistant, `migration/`): `export`
on the 4.14 node writes one GPG encrypted file, `import` on a fresh 5.0.0 node
reads it. The only rollback is reinstalling 4.x and restoring a backup, so take
a VM snapshot first.

## What the tool moves

`export` reads the 4.x passwords from `wazuh-install-files.tar`, or asks for
the indexer `admin` and Server API `wazuh` passwords. It asks for the 4.x
dashboard URL (or reads `DASHBOARD4_URL`), stops and disables the 4.x manager
and Filebeat, and writes the encrypted file (passphrase of at least 12
characters) to the home directory of the sudo user, or to `-o`.

Parts (select them with `--only`): `agents`, `users`, `settings`, `ruleset`,
`dashboards`, `alerts`, `archives`.

`import [FILE]` needs exactly Wazuh 5.0.0, installed and running. It reads the
current 5.0 passwords from `/etc/wazuh-indexer/export/credentials.env` and
`/etc/wazuh-manager/export/credentials.env` and refuses when they do not match
the running services. It imports in this order: users, settings (converts
`ossec.conf` to `wazuh-manager.conf`), ruleset (custom rules to Sigma, CDB
lists), agents (same IDs and keys), dashboards, then old alerts and archives.
It puts the 4.x `authd.pass` in place when it has at least 16 characters, and
writes a report to `/root/wazuh-migrate/import/report.md`.

## Procedure with this module

1. Disable the Puppet agent on the Wazuh node (`puppet agent --disable 'wazuh 5.0'`)
   and take a snapshot.
2. Back up per the migration guide, then run the export as the last step on 4.x:
   `sudo DASHBOARD4_URL=https://127.0.0.1:5000 ./wazuh-migrate.sh export`.
   Copy the file and its passphrase off the host.
3. Remove 4.x: `apt purge wazuh-manager wazuh-indexer wazuh-dashboard filebeat`,
   remove `/var/ossec`, `/etc/wazuh-indexer`, `/var/lib/wazuh-indexer`,
   `/etc/wazuh-dashboard`, `/usr/share/wazuh-dashboard`, `/etc/filebeat`,
   `/var/tmp/indexer-security-init.lock` and the old apt pins.
4. Switch hiera to 5.0 (repo `5.x`, module branch `wazuh-5.0`) and set
   `wazuh::manager::remote_legacy_enabled: false` and leave
   `wazuh::manager::authd_password` unset until the import is done, so 4.x
   agents cannot re-enroll and get new IDs. Run Puppet once: it installs a
   clean, empty 5.0.0. Do not seed or rotate passwords before the import.
5. Import, skipping `settings` because Puppet owns `wazuh-manager.conf`:
   `sudo DASHBOARD5_URL=https://127.0.0.1:5000 ./wazuh-migrate.sh import FILE --only users,ruleset,agents,dashboards,alerts,archives`.
   Translate the settings you need into hiera instead (rehearse the import with
   `settings` on a clone to read its settings report).
6. Set `remote_legacy_enabled` back to `true` and `authd_password` to the 4.x
   enrollment password, and run Puppet. 4.14 agents keep
   working on 1514/1515.
7. Upgrade agents through Puppet (`manager_ca`, then `agent_package_version: 5.0.0`),
   not with `import --upgrade-agents`, or Puppet's apt pin fights the upgrade.
   The 4.x manager `<white_list>` is gone: list the addresses active responses
   must never block in `wazuh::agent::ossec_active_response_allowlist` (5.x
   agents; IPs or CIDRs only).

Never run `wazuh::securityadmin` again after the import (do not delete its lock
file): `indexer-security-init.sh` would reset the imported indexer users.
