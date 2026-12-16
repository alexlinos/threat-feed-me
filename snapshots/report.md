# Infra list watch — 2026-12-16 02:26 UTC

| source | entries | +added | -removed | %change | status |
|---|---|---|---|---|---|
| aws_ip_ranges | 17961 | 9 | 0 | 0.05 | ok |
| m365_endpoints | 303 | 0 | 0 | 0.0 | ok |
| m365_gcc_high | 127 | 0 | 0 | 0.0 | ok |
| m365_dod | 121 | 0 | 0 | 0.0 | ok |
| m365_china | 135 | 0 | 0 | 0.0 | ok |
| gcp_cloud | 1169 | 6 | 0 | 0.52 | ok |
| gcp_goog | 148 | 0 | 0 | 0.0 | ok |
| azure_service_tags | 104009 | 3623 | 12194 | 14.05 | ALERT: changed 14.0% of entries (threshold 10%) |
| cloudflare_ips | 22 | 0 | 0 | 0.0 | ok |
| github_meta | 7672 | 465 | 1340 | 21.12 | ALERT: changed 21.1% of entries (threshold 10%) |
| zoom_ips | 136 | 0 | 0 | 0.0 | ok |
| atlassian_ips | 978 | 3 | 0 | 0.31 | ok |
| okta_ips | 3213 | 117 | 114 | 7.2 | ok |
| fastly_ips | 24 | 0 | 0 | 0.0 | ok |
| oci_ips | 1189 | 0 | 0 | 0.0 | ok |
| digitalocean_ips | 1246 | 0 | 0 | 0.0 | ok |
| stripe_ips | 177 | 0 | 0 | 0.0 | ok |

## aws_ip_ranges
- added: `v4|ap-southeast-1|AMAZON|56.10.210.0/23`
- added: `v4|ap-southeast-3|AMAZON|1.178.86.0/24`
- added: `v4|ap-southeast-3|EC2|1.178.86.0/24`
- added: `v4|eu-central-1|AMAZON|3.33.3.0/24`
- added: `v4|eu-central-1|AMAZON|69.107.13.192/29`

## gcp_cloud
- added: `v4|us-central1|Google Cloud|34.183.192.0/20`
- added: `v4|us-central1|Google Cloud|34.184.192.0/20`
- added: `v4|us-east1|Google Cloud|34.183.178.0/24`
- added: `v4|us-east1|Google Cloud|34.184.177.0/24`
- added: `v4|us-east5|Google Cloud|34.183.184.0/21`

## azure_service_tags
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1010:404::/47`
- added: `cidr|AzureCloud.australiacentral2|australiacentral2|2603:1061:1600:c010::/60`
- added: `cidr|AzureCloud.australiacentral|australiacentral|2603:1010:304::/47`
- added: `cidr|AzureCloud.australiacentral|australiacentral|2603:1061:1600:c000::/60`
- added: `cidr|AzureCloud.australiaeast|australiaeast|172.146.0.0/17`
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

## atlassian_ips
- added: `atlassian|github-for-jira|egress|2401:1d80:321c:3::/64`
- added: `atlassian|github-for-jira|egress|2401:1d80:321c:4::/64`
- added: `atlassian|github-for-jira|egress|2401:1d80:321c:5::/64`

## okta_ips
- added: `okta|apac|core|13.112.95.21/32`
- added: `okta|apac|core|13.159.80.246/32`
- added: `okta|apac|core|3.104.132.223/32`
- added: `okta|apac|core|54.178.107.30/32`
- added: `okta|apac|workflows|13.112.95.21/32`
- removed: `okta|apac|core|13.158.172.177/32`
- removed: `okta|apac|core|3.106.8.75/32`
- removed: `okta|apac|core|52.196.248.182/32`
- removed: `okta|apac|core|57.181.220.171/32`
- removed: `okta|apac|workflows|13.158.172.177/32`
