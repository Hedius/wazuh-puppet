# Copyright (C) 2015, Wazuh Inc.
# @summary Loads the security configuration into a new Wazuh 5.0 indexer cluster, once.
#
# Runs `indexer-security-init.sh` the first time only (guarded by a lock file).
# In a cluster, declare this class on one indexer node only; it needs the
# admin pair there, and every node of `initial_cluster_manager_nodes` running.
# Until they all run, the script fails and Puppet retries it on the next run.
#
# Do not remove the lock file on a running cluster: the script loads the
# shipped `wazuh-indexer-security/*.yml` files and would replace every user,
# role and mapping created since (for example by the migration tool's import).
#
# @param indexer_security_init_lockfile
#   Marker written after a successful run.
# @param indexer_network_host
#   Host the script connects to. Unset, the script reads `network.host` from
#   `opensearch.yml` (the loopback when that is `0.0.0.0`).
class wazuh::securityadmin (
  Stdlib::Absolutepath $indexer_security_init_lockfile = '/var/tmp/indexer-security-init.lock',
  Optional[String[1]] $indexer_network_host = undef,
) {
  $host_arg = $indexer_network_host ? {
    undef   => '',
    default => " -ho ${indexer_network_host}",
  }

  exec { 'Initialize the Opensearch security index in Wazuh indexer':
    path    => ['/usr/bin', '/bin', '/usr/sbin', '/sbin'],
    command => "/usr/share/wazuh-indexer/bin/indexer-security-init.sh${host_arg} && touch ${indexer_security_init_lockfile}",
    creates => $indexer_security_init_lockfile,
    require => Service['wazuh-indexer'],
  }
}
