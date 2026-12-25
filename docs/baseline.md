# Linux 主机只读检查表

以下仅供后续明确获准的检查使用。优先使用已有控制台会话，按需逐段执行。无需上传脚本、写文件或安装依赖。登录、命令历史和审计可能留痕。命令缺失或权限不足时标记未知，不自动提权。原始输出只在受控终端查看。

## A. 先查现有记录

- 确认实例身份、带外救援入口、维护窗口、关键业务、已有监控及告警阈值。确认原有 SSH 端口及主机密钥指纹的可信来源。
- 从已有架构资料核对 VPC、对等网络、负载均衡、云防火墙、安全组、DNS、容器地址池、专线及 VPN。确认是否有合适的独立运维节点。
- 记录依赖的云内地址，包括 DNS 上游、元数据、对象存储、数据库、缓存和内部代理。不能只看默认路由。

## B. 系统与网络

```bash
cat /etc/os-release
uname -r
getenforce
ls -l /dev/net/tun
ip -br link
ip -br address
ip -4 rule show
ip -6 rule show
ip -4 route show table all
ip -6 route show table all
readlink -f /etc/resolv.conf
awk '$1 == "nameserver" {print $2}' /etc/resolv.conf
compgen -e | grep -i proxy
```

代理检查只列出当前 Bash 环境中的变量名，不能代表系统服务和容器。不要输出完整环境、代理 URL 或服务配置。如果 DNS 指向本地存根，需从已有网络管理资料另行确认上游。

## C. 暴露面与现有网络组件

```bash
ss -H -lntu
systemctl is-active firewalld nftables docker tailscaled NetworkManager systemd-resolved
cat /proc/sys/net/ipv4/ip_forward
cat /proc/sys/net/ipv6/conf/all/forwarding
```

重点核对 `*`、`0.0.0.0` 和 `[::]` 上的监听。服务未激活不代表没有过滤规则，端口列表也不能覆盖全部容器 NAT 映射。发现已有 Tailscale、其他 VPN 或多套策略路由，先查清归属和依赖。

## D. 按已有权限补充

优先查看已保存的网络规则和容器清单。以下各项只在相应组件已运行、已有查看权限且在本次检查范围内时按需使用。Docker 客户端必须已确认指向本机守护进程，不要为了采集启用服务或给 Agent 开通 Docker 权限。

```bash
firewall-cmd --get-active-zones
firewall-cmd --list-all-zones
nft list ruleset
iptables-save
ip6tables-save
docker network ls
docker ps --format '{{.Ports}}'
```

如需确认某个本地 Docker 网络的地址池，用实际网络 ID 替换示例中的 `NETWORK_ID`，只取子网字段。

```bash
docker network inspect --format '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' NETWORK_ID
```

## E. 在本机整理结论

将实际接口前缀、非默认目的网段、策略匹配网段、VPN 与容器地址池、已知依赖地址逐行整理，按 [README](../README.md) 离线检查。单个 DNS 或依赖地址使用裸 IP。默认路由、策略优先级、下一跳、包标记、NAT 和防火墙顺序需人工对照。

复制下面的表格到受控记录中。每次变更前后逐项比较，未采集项保留为未知。

| 项目 | 变更前 | 变更后 | 差异、影响及处理 |
| --- | --- | --- | --- |
| 公网 HTTPS、核心交易、错误率与时延 | 未知 | 待查 | |
| 原 SSH 路径、带外救援 | 未知 | 待查 | |
| 双栈路由、策略、VPN、地址重叠 | 未知 | 待查 | |
| DNS 上游、出站代理、关键依赖 | 未知 | 待查 | |
| 防火墙、NAT、容器网络与健康 | 未知 | 待查 | |
| 通配监听、Tailscale 私网权限、凭据撤销 | 未知 | 待查 | |

若发现重叠、权限过宽或关键项未知，暂停直接接入，评估跳板机在其自身网络环境下是否也存在同类问题。仅分享脱敏结论，避免分享完整地址、规则、域名、业务名称、凭据或原始日志。
