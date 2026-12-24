# Infra list watch — 2026-12-24 14:00 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17996 | 5 | 0 | 0.03 | ok |
| m365_endpoints | 303 | 0 | 0 | 0.0 | ok |
| m365_gcc_high | 127 | 0 | 0 | 0.0 | ok |
| m365_dod | 121 | 0 | 0 | 0.0 | ok |
| m365_china | 135 | 0 | 0 | 0.0 | ok |
| gcp_cloud | 1169 | 0 | 0 | 0.0 | ok |
| gcp_goog | 148 | 0 | 0 | 0.0 | ok |
| azure_service_tags | 100978 | 1074 | 12676 | 12.21 | ALERT: changed 12.2% of entries (threshold 10%) |
| cloudflare_ips | 22 | 0 | 0 | 0.0 | ok |
| github_meta | 7674 | 467 | 1340 | 21.14 | ALERT: changed 21.1% of entries (threshold 10%) |
| zoom_ips | 136 | 0 | 0 | 0.0 | ok |
| atlassian_ips | 978 | 0 | 0 | 0.0 | ok |
| okta_ips | 3228 | 136 | 131 | 8.28 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1253 | 65 | 1 | 5.55 | ok |
| digitalocean_ips | 1246 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- added: `v4|GLOBAL|AMAZON|103.14.4.0/24`
- added: `v4|GLOBAL|AMAZON|103.14.5.0/24`
- added: `v4|GLOBAL|GLOBALACCELERATOR|103.14.4.0/24`
- added: `v4|GLOBAL|GLOBALACCELERATOR|103.14.5.0/24`
- added: `v4|us-east-1|EFS|32.203.40.0/23`

## azure_service_tags
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|23.103.173.96/27`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404::/47`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1061:13f4:400::/56`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1061:1600:c010::/60`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1063:2001:c010::/60`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:1000::/52`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:100::/56`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:10::/60`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:2000::/51`
- removed: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404:200::/55`

## github_meta
- added: `meta|actions|100.48.26.188/32`
- added: `meta|actions|13.104.173.192/27`
- added: `meta|actions|130.107.0.0/16`
- added: `meta|actions|132.220.0.0/16`
- added: `meta|actions|134.149.0.0/17`
- removed: `meta|actions|130.107.0.0/22`
- removed: `meta|actions|130.107.128.0/17`
- removed: `meta|actions|130.107.16.0/20`
- removed: `meta|actions|130.107.32.0/19`
- removed: `meta|actions|130.107.4.0/23`

## okta_ips
- added: `okta|apac|core|13.210.155.253/32`
- added: `okta|apac|core|3.105.163.131/32`
- added: `okta|apac|core|3.105.67.169/32`
- added: `okta|apac|core|35.79.230.198/32`
- added: `okta|apac|core|54.253.5.69/32`
- removed: `okta|apac|core|13.236.22.141/32`
- removed: `okta|apac|core|52.63.110.3/32`
- removed: `okta|apac|core|52.63.18.113/32`
- removed: `okta|apac|core|52.68.216.41/32`
- removed: `okta|apac|core|54.66.75.94/32`

## oci_ips
- added: `oci|ap-chennai-1|OBJECT_STORAGE|168.110.168.0/22`
- added: `oci|ap-chennai-1|OCI|168.110.128.0/19`
- added: `oci|ap-chennai-1|OSN|168.110.160.0/26`
- added: `oci|ap-chennai-1|OSN|168.110.160.128/25`
- added: `oci|ap-chennai-1|OSN|168.110.161.192/26`
- removed: `oci|eu-amsterdam-1|OCI|140.204.84.0/23`
