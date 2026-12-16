# Wazuh Puppet module

[![Slack](https://img.shields.io/badge/slack-join-blue.svg)](https://wazuh.com/community/join-us-on-slack/)
[![Email](https://img.shields.io/badge/email-join-blue.svg)](https://groups.google.com/forum/#!forum/wazuh)
[![Documentation](https://img.shields.io/badge/docs-view-green.svg)](https://documentation.wazuh.com)
[![Web](https://img.shields.io/badge/web-view-green.svg)](https://wazuh.com)
![Kitchen tests for Wazuh Puppet](https://github.com/wazuh/wazuh-puppet/workflows/Kitchen%20tests%20for%20Wazuh%20Puppet/badge.svg)

This module installs and configures the Wazuh 5.0 agent, manager, indexer and dashboard.

## Wazuh 5.0

Wazuh 5.0 is a new installation, not an upgrade: the 5.0 manager, indexer and
dashboard packages refuse to install over 4.x. Filebeat is gone, the manager
lives in `/var/wazuh-manager` and `/etc/wazuh-manager`, and every package mints
its own CA, certificates and passwords at installation. See
[docs/migration-4x-to-5x.md](docs/migration-4x-to-5x.md) to move a 4.x
installation over.

All-in-one node, in the order the packages need:

```puppet
class { 'wazuh::repo': }                       # production/5.x
class { 'wazuh::indexer': }                    # mints the indexer CA and passwords
-> class { 'wazuh::securityadmin': }           # indexer-security-init.sh, once
-> class { 'wazuh::manager':
  cluster_key    => 'a32characterlongalphanumerickey0', # [A-Za-z0-9]{32}
  authd_password => Sensitive('at-least-16-characters'),
}
-> class { 'wazuh::dashboard':
  server_host => '127.0.0.1',
  server_port => 5000,
}
```

### Clusters and separate hosts

On one host, each package mints its own CA and the manager and dashboard
import the indexer's trust and passwords from its `export/` directory. Across
hosts nothing can be imported: every node must trust one root CA and share
one set of passwords, and both must be in place **before** the package is
installed, or the package mints a CA of its own. The classes take the PEM
contents (keys as `Sensitive`) and the passwords, and place them with the
owners and modes of the upstream clusterized guide, ordered before the
package. Certificates are expected as `wazuh-certs-tool.sh` issues them: the
indexer node pair with the extended key usages serverAuth and clientAuth, the
admin pair clientAuth, the dashboard, `remoted` and `apid` pairs serverAuth,
unencrypted PKCS#8 keys for the indexer.

```puppet
# Every indexer node (securityadmin on one node only, once all of them run)
class { 'wazuh::indexer':
  node_name                     => 'indexer-1',
  network_host                  => '10.0.0.1',
  initial_cluster_manager_nodes => ['indexer-1', 'indexer-2', 'indexer-3'],
  seed_hosts                    => ['10.0.0.1', '10.0.0.2', '10.0.0.3'],
  nodes_dn                      => [
    'CN=indexer-1,OU=Wazuh,O=Wazuh,L=California,C=US',
    'CN=indexer-2,OU=Wazuh,O=Wazuh,L=California,C=US',
    'CN=indexer-3,OU=Wazuh,O=Wazuh,L=California,C=US',
  ],
  admin_password                => $admin_password,        # same on every node
  kibanaserver_password         => $kibanaserver_password,
  manager_password              => $indexer_manager_password,
  root_ca                       => $root_ca,
  node_cert                     => $indexer_1_cert,
  node_key                      => Sensitive($indexer_1_key),
  admin_cert                    => $admin_cert,
  admin_key                     => Sensitive($admin_key),
  settings                      => { 'cluster.default_number_of_replicas' => 1 },
}

# Manager master (workers: cluster_node_type => 'worker', cluster_bind_addr => '0.0.0.0')
class { 'wazuh::manager':
  cluster_key       => $cluster_key,                       # same on every node
  cluster_node_name => 'master',
  cluster_bind_addr => '10.0.0.4',
  cluster_nodes     => ['10.0.0.4'],
  indexer_hosts     => ['https://10.0.0.1:9200', 'https://10.0.0.2:9200', 'https://10.0.0.3:9200'],
  api_password      => $api_password,
  wui_password      => $wui_password,
  indexer_password  => $indexer_manager_password,
  root_ca           => $root_ca,
  remoted_cert      => $master_remoted_cert,
  remoted_key       => Sensitive($master_remoted_key),
  apid_cert         => $master_apid_cert,
  apid_key          => Sensitive($master_apid_key),
  api_settings      => { 'host' => ['10.0.0.4'] },          # the dashboard is remote
}

# Dashboard on its own host
class { 'wazuh::dashboard':
  indexer_hosts         => ['https://10.0.0.1:9200', 'https://10.0.0.2:9200', 'https://10.0.0.3:9200'],
  api_url               => 'https://10.0.0.4',              # the master: the API runs there only
  kibanaserver_password => $kibanaserver_password,
  wui_password          => $wui_password,
  cert                  => $dashboard_cert,
  key                   => Sensitive($dashboard_key),
  indexer_ca            => $root_ca,
  manager_ca            => $root_ca,
}
```

The packages read passwords once, at installation (the dashboard fills empty
keystore entries from `local.env` at every start). A changed certificate is
placed and the service restarted.

What the module manages and what it leaves to the packages:

* `wazuh::indexer`: optional `local.env` seeds and certificates before the
  package, single keys of `opensearch.yml` (`network.host`, `node.name`,
  `cluster.name`, `path.repo`, the cluster lists, plus `settings`; lists in
  block style), the JVM heap and the service. The rest of `opensearch.yml` is
  written by the package and left alone.
* `wazuh::manager`: the whole `wazuh-manager.conf`, rendered from parameters
  plus the `config` hash and validated with `wazuh-manager-conf` before it is
  written; optional `authd.pass`, `api.yaml` keys, internal options and the
  default group's `agent.conf`.
* `wazuh::dashboard`: the whole `opensearch_dashboards.yml` (the package
  defaults plus `config`). Advanced settings can be forced with flat keys such
  as `uiSettings.overrides.enrollment.dns`.
* Passwords are generated by the packages and published in
  `/etc/wazuh-indexer/export/credentials.env` and
  `/etc/wazuh-manager/export/credentials.env`. Seeds given to the classes must
  have 12 to 64 characters from `A-Z a-z 0-9 . , _ + : @ % ^ = ~ -` with all four
  classes. Seeds and SANs are read once, at installation.
* `wazuh::agent` writes the 5.x agent configuration (`<agent><manager><endpoint>`
  on port 1517) when `agent_package_version` is 5.0.0 or later, and the 4.x
  configuration otherwise. Set `manager_ca` (the manager's
  `/etc/wazuh-manager/certs/root-ca.pem`) so the agent verifies the manager.
  It enrolls with `agent_auth_password` (via `<authorization_pass_path>`) or
  with `enrollment_token`. `ossec_active_response_allowlist` (5.x only, IPs or
  CIDRs) lists addresses no active response may block; it replaces the 4.x
  manager `<white_list>`.

Removed in 5.0: `wazuh::filebeat_oss`, `wazuh::certificates`,
`wazuh::integration`, `wazuh::email_alert`, `wazuh::reports`,
`wazuh::command`, `wazuh::addlog` and `wazuh::params_manager`: integrations,
e-mail and reports are no longer part of `wazuh-manager.conf` (use the dashboard Notifications).

## Documentation

* [Full documentation](http://documentation.wazuh.com)
* [Wazuh Puppet module documentation](https://documentation.wazuh.com/current/deploying-with-puppet/index.html)
* [Puppet Forge](https://forge.puppetlabs.com/wazuh/wazuh)

## Branches

* `main` branch contains the latest code, be aware of possible bugs on this branch.

## Contribute

If you want to contribute to our project please don't hesitate to send a pull request. You can also join our users [mailing list](https://groups.google.com/d/forum/wazuh) or the [Wazuh Slack community channel](https://wazuh.com/community/join-us-on-slack/) to ask questions and participate in discussions.

## Credits and thank you

This Puppet module has been authored by Nicolas Zin, and updated by Jonathan Gazeley and Michael Porter. Wazuh has forked it with the purpose of maintaining it. Thank you to the authors for the contribution.

## License and copyright

WAZUH
Copyright (C) 2015, Wazuh Inc.  (License GPLv2)

## Web References

* [Wazuh website](http://wazuh.com)
