# Infra list watch — 2026-12-26 13:21 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17997 | 0 | 2 | 0.01 | ok |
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
| okta_ips | 3227 | 104 | 103 | 6.42 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1253 | 0 | 0 | 0.0 | ok |
| digitalocean_ips | 1246 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- removed: `v4|ap-southeast-3|AMAZON|1.178.86.0/24`
- removed: `v4|ap-southeast-3|EC2|1.178.86.0/24`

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
- added: `okta|apac|core|13.239.94.95/32`
- added: `okta|apac|core|16.176.61.233/32`
- added: `okta|apac|pam|13.238.30.0/32`
- added: `okta|apac|pam|52.221.54.109/32`
- added: `okta|apac|workflows|13.239.94.95/32`
- removed: `okta|apac|core|13.238.238.44/32`
- removed: `okta|apac|core|32.236.51.198/32`
- removed: `okta|apac|pam|13.239.217.189/32`
- removed: `okta|apac|pam|18.143.8.75/32`
- removed: `okta|apac|workflows|13.238.238.44/32`
