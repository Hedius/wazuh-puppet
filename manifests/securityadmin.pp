# Copyright (C) 2015, Wazuh Inc.
# @summary Loads the security configuration into a new Wazuh 5.0 indexer cluster, once.
#
# Runs `indexer-security-init.sh` the first time only (guarded by a lock file).
# Do not remove the lock file on a running cluster: the script loads the
# shipped `wazuh-indexer-security/*.yml` files and would replace every user,
# role and mapping created since (for example by the migration tool's import).
#
# @param indexer_security_init_lockfile
#   Marker written after a successful run.
# @param indexer_network_host
#   Host the script connects to.
class wazuh::securityadmin (
  Stdlib::Absolutepath $indexer_security_init_lockfile = '/var/tmp/indexer-security-init.lock',
  String[1] $indexer_network_host = '127.0.0.1',
) {
  exec { 'Initialize the Opensearch security index in Wazuh indexer':
    path    => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
    command => "/usr/share/wazuh-indexer/bin/indexer-security-init.sh -ho ${indexer_network_host} && touch ${indexer_security_init_lockfile}",
    creates => $indexer_security_init_lockfile,
    require => Service['wazuh-indexer'],
  }
}
