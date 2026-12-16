require 'spec_helper'

describe 'wazuh::dashboard' do
  cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
  key = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"

  supported_os = [
    { 'operatingsystem' => 'Debian', 'operatingsystemrelease' => ['12'] },
  ]

  on_supported_os(supported_os: supported_os).each do |os, facts|
    context "on #{os}" do
      let(:facts) { facts }
      let(:pre_condition) { 'include apt' }

      context 'with defaults' do
        it { is_expected.to compile.with_all_deps }
        it { is_expected.not_to contain_file('/etc/wazuh-dashboard/local.env') }
        it { is_expected.not_to contain_file('/etc/wazuh-dashboard/certs') }
      end

      context 'against a remote indexer cluster and manager master' do
        let(:params) do
          {
            indexer_hosts: ['https://10.0.0.1:9200', 'https://10.0.0.2:9200'],
            api_url: 'https://10.0.0.3',
            kibanaserver_password: sensitive('K1bana.Password'),
            wui_password: 'Wu1.Password.x',
            cert: cert,
            key: sensitive(key),
            indexer_ca: cert,
            manager_ca: cert,
          }
        end

        it { is_expected.to compile.with_all_deps }
        it do
          is_expected.to contain_file('/etc/wazuh-dashboard/local.env')
            .with_mode('0600').with_show_diff(false)
            .that_comes_before('Package[wazuh-dashboard]')
        end
        it 'seeds both passwords' do
          content = catalogue.resource('File', '/etc/wazuh-dashboard/local.env')[:content]
          content = content.unwrap if content.respond_to?(:unwrap)
          expect(content).to eq("WAZUH_INDEXER_KIBANASERVER_PASSWORD=K1bana.Password\nWAZUH_MANAGER_WUI_PASSWORD=Wu1.Password.x\n")
        end
        ['dashboard.pem', 'dashboard-key.pem', 'indexer-ca.pem', 'manager-ca.pem'].each do |f|
          it { is_expected.to contain_file("/etc/wazuh-dashboard/certs/#{f}").with_mode('0640').that_comes_before('Package[wazuh-dashboard]') }
        end
        it { is_expected.to contain_file('/etc/wazuh-dashboard/opensearch_dashboards.yml').with_content(%r{url: https://10.0.0.3}) }
        it { is_expected.to contain_file('/etc/wazuh-dashboard/opensearch_dashboards.yml').with_content(%r{https://10.0.0.2:9200}) }
      end

      context 'with a certificate but no key' do
        let(:params) { { cert: cert } }

        it { is_expected.to compile.and_raise_error(%r{cert and key together}) }
      end

      context 'with a weak password' do
        let(:params) { { wui_password: 'short' } }

        it { is_expected.to compile.and_raise_error(%r{wui_password}) }
      end
    end
  end
end
