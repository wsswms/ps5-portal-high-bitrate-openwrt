# OpenWrt：内核转发 + SNAT + NFQUEUE 实验方案

这是上游 OpenWrt 移植的**独立实验副本**。它解决了一个现场中原始中继未能完成局域网握手的问题：Portal 的出站流量被引到中继，由命名空间内核转发，并使用 SNAT 让回程也经过中继；只把 Portal → PS5 的 UDP/9296 交给 NFQUEUE 检查。上游原始服务和 LuCI 页面不管理此副本；本目录另提供独立的 LuCI 控制页。

本方案曾在一个 ARM64、基于 OpenWrt 的设备及 Portal 7.3.2 上实测：原样放行时画面与操作正常；65 档位下修改 1 次启动报文后，PS5 接受握手并连续 7 次报告约 63.1 Mbps 目标，用户观察到约 56–59 Mbps，复测画面和操作正常。100 和 200 档位也各通过一次画面与按键测试：100 档位连续 7 次报告约 97.1 Mbps 目标；200 档位首次报告约 194.2 Mbps，随后在采样中降至约 145 Mbps，抓包有少量丢包。150 档位下，用户报告约 17 分钟游玩期间画面和按键正常，Portal 显示码率随场景约为 60–120 Mbps。目标码率不是固定视频吞吐，也不能用抓包丢包推断实际转发丢包；更长时间的稳定性、设备重启后自动启动、其他硬件及系统版本尚未充分验证。实验过程及不确定性详见 [故障与解决办法](TROUBLESHOOTING.zh-CN.md)。

## 工作机制与前提

```text
Portal --(定向 ARP 引导)--> 中继命名空间 --> PS5
                             |  入站 UDP/9296：NFQUEUE 检查和修改启动报文
                             |  SNAT：源地址转换为中继独立地址
Portal <--(反向 NAT/内核转发)-- 中继 <-------- PS5 的回包和视频
```

PS5、Portal 和路由器必须能在同一 IPv4 二层网络互通，使用普通 LAN 网桥。中继要一个未分配的独立 IPv4 地址，不能与设备、路由器或 DHCP 动态范围冲突；请在自己的网络中完成地址规划。保留现有互联网代理/加速方案，本地设备对的数据不要绕进不支持本地目的地址的代理隧道。所有视频回程经过中继，会增加路由器负载和局域网带宽需求。跨 VLAN、访客隔离、远程公网串流未验证。

## 安装范围与依赖

此目录是研究用源码，**尚不是完整的一键安装包**：上游原始安装器不会安装或配置独立中继。以下步骤面向熟悉 OpenWrt 命名空间与恢复的使用者；请先准备本地或其他独立管理入口。不要在正在进行的串流中切换路径。正常测试不设固定时长，但故障守护程序可能因进程或健康检查异常主动恢复网络。

1. 按上游 OpenWrt 安装指南安装并配置原版，用原版 `portal-bitrate configure` 登记网桥、一个空闲中继地址以及 PS5 / Portal 的地址和 MAC；配置 65 档位，保持原版服务及开机自启关闭。不要在两个服务同时运行时执行配置。原版配对配置只保存在本机，不要提交到仓库。
2. 确保安装了 Python 3、Scapy、libpcap、`tcpdump`、`nft`、完整 `ip` 工具、veth、netfilter queue 内核模块与 `libnetfilter_queue.so.1`。具体包名随发行版和软件源变化，内核模块必须与运行中的内核匹配。实测设备上额外使用 `kmod-nfnetlink-queue`、`kmod-nft-queue` 和 `libnetfilter-queue1`；这不是其他发行版的通用包名。
3. 将本目录的 `.py` 文件复制到路由器 `/opt/portal-bitrate-kernel-snat/`，将 `portal-bitrate-nfq` 安装到 `/usr/sbin/`、`portal-bitrate-nfq.init` 安装为 `/etc/init.d/portal-bitrate-nfq` 并赋予可执行权限。不要复制测试数据、其他人的配对文件、pcap 或验证凭据。建议先检查目标路径是否已有文件，避免覆盖。
4. 保持原版关闭；下面先独立启动未修改码率的内核转发，再人工验证。不同 SSH 窗口需持续连接；如连接丢失，先确认守护恢复和网络状态，不要直接删除命名空间。

## 每台设备的首次验证

**这些步骤会改变局域网内两台设备的通信路径，可能中断串流。** 地址、MAC、抓包和生成的凭据只保留在路由器；不要将其提交、上传或粘贴到公开 issue。命令中的路径是程序安装路径，并非网络地址示例。

1. 断开 Portal 串流。窗口 A 启动内核中继并保持运行：

   ```sh
   python3 -u /opt/portal-bitrate-kernel-snat/portal_openwrt.py baseline --hold
   ```

   等待 `BASELINE READY`。此阶段仅传输，不修改码率；进程不能与原版同时运行。

2. 在窗口 B 启动队列观察器并保持运行：

   ```sh
   ip netns exec portal-bitrate python3 -u /opt/portal-bitrate-kernel-snat/nfq_relay.py observe
   ```

   等待 `NFQUEUE READY observe` 后重新连接 Portal，确认画面和操作正常。窗口 C 执行以下命令，并根据实际观察输入 `YES`；程序会确认队列健康及至少一个符合条件的启动报文，然后在 `/tmp` 保存本地凭据：

   ```sh
   python3 /opt/portal-bitrate-kernel-snat/validation_receipt.py observe
   ```

3. 断开串流，在窗口 B 按 Ctrl+C，确认观察器退出；窗口 A 保持运行。启动 65 档位队列：

   ```sh
   ip netns exec portal-bitrate python3 -u /opt/portal-bitrate-kernel-snat/nfq_relay.py 65
   ```

   等待 `NFQUEUE READY 65`。窗口 C 在同一命名空间的 `relay0` 接口开始完整抓包，然后再连接 Portal。将过滤表达式中的 `<PS5_IP>` 和 `<RELAY_IP>` 分别替换为自己的 PS5 和中继地址；保留单引号。抓包包含私有网络数据，应保持本地、权限受限；Ctrl+C 只停止采集，不会停止中继：

   ```sh
   umask 077
   ip netns exec portal-bitrate tcpdump -p -ni relay0 -s 65535 -U -w /tmp/portal-validation.pcap 'src host <PS5_IP> and dst host <RELAY_IP>'
   ```

   确认画面和按键正常，并等待多条质量报告后停止抓包。用窗口 C 验证 PS5 的接受响应、流信息及连续至少三条不低于 50 Mbps 的目标报告：

   ```sh
   python3 /opt/portal-bitrate-kernel-snat/validation_receipt.py active --pcap /tmp/portal-validation.pcap
   ```

   只有这是**本次修改会话的新抓包**且画面、按键正常时才输入 `YES`。本地持久凭据绑定设备配置及相关源码；它不上传抓包，也不保证后续版本兼容。最后断开串流，停止窗口 B 的队列，然后停止窗口 A 的中继；确认恢复成功后按自己的数据保留要求删除抓包。`/tmp` 中的抓包可能包含认证相关数据。

4. 使用服务管理器（原版服务保持关闭）：

   ```sh
   portal-bitrate-nfq start
   portal-bitrate-nfq status
   portal-bitrate-nfq stop
   ```

   `stop` 返回后恢复可能仍在进行。用 `status` 确认 `state` 为 `stopped`、`namespace_present` 为 `false`，再尝试重启。如果恢复失败或命名空间仍在，检查状态和恢复记录，**不要强行删除接口或覆盖配置**。该服务没有默认开机自启；是否使用 `enable` 需自行评估，重启后的自动启动尚未经本实验充分验证。

`validation_receipt.py` 是为整理复现步骤新增的辅助工具；已有的设备成功测试使用人工分析生成验证凭据，尚未在另一套真实设备上用此辅助工具完成端到端测试。不要把当前机器上的既有凭据当作其他设备的验证结果。

## 独立 LuCI 页面与档位

在上面的 65 Mbps 实机验证通过后，先断开串流、停止中继并确认恢复完成。在本目录运行 `python3 install-ui.py`，安装「服务 → PS Portal 内核中继」页面。安装器要求已有匹配的 65 Mbps 验证凭据，会核对核心源码，备份被替换的文件，并拒绝在中继或恢复进程仍在运行时安装；它会重启 rpcd 以注册页面，但不启动中继，也不修改开机自启设置。上游原版页面仍独立存在，两套中继不能同时运行。

独立页面支持查看运行状态、保存 65/100/150/200 Mbps 档位、启动和停止，以及单独设置开机自启。启动或停止前需由操作者确认串流已断开；切换档位必须先停止并等待恢复，保存后重新启动并重新连接才生效。65 Mbps 的验证记录仅证明当前设备的 65 Mbps 基线，不会自动证明其他档位可用；页面对高档位要求单独确认，并持续标为实验功能。150 Mbps 变换复用项目中 Raspberry Pi 实验实现；各设备的实际目标、画面及按键都需要逐档确认。

开机自启只控制独立服务，设置本身不立即改变运行状态。**设备重启后的启动顺序尚未实机验证**。如果两套服务都被设置为自启，应先取消原版自启，避免竞争网络命名空间；独立服务启动时也会拒绝原版被启用的配置。发生故障时请查看状态和路由器日志；不要在恢复尚未结束时强行移除命名空间。
