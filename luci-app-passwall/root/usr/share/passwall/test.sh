#!/bin/sh

. /usr/share/passwall/utils.sh

test_url() {
	local url=$1
	local try=1
	[ -n "$2" ] && try=$2
	local timeout=2
	[ -n "$3" ] && timeout=$3
	local extra_params=$4
	local status
	local max_time=$((timeout + 3))
	local retry_max_time=$((max_time * (try + 1) + try))
	curl --help all | grep "\-\-retry-all-errors" > /dev/null
	[ $? == 0 ] && extra_params="--retry-all-errors ${extra_params}"
	status=$(/usr/bin/curl -I -o /dev/null -skL $extra_params --connect-timeout ${timeout} --max-time ${max_time} --retry ${try} --retry-delay 1 --retry-max-time ${retry_max_time} -w %{http_code} "$url") || status=000
	case "$status" in
		204|\
		200)
			status=200
		;;
	esac
	printf '%s' "$status"
}

test_proxy() {
	result=0
	status=$(test_url "https://www.google.com/generate_204" ${retry_num} ${connect_timeout})
	if [ "$status" = "200" ]; then
		result=0
	else
		status2=$(test_url "https://www.baidu.com" ${retry_num} ${connect_timeout})
		if [ "$status2" = "200" ]; then
			result=1
		else
			result=2
			ping -c 3 -W 1 223.5.5.5 > /dev/null 2>&1
			[ $? -eq 0 ] && {
				result=1
			}
		fi
	fi
	echo $result
}

node_probe() (
	local result=0
	local node_id=$1
	local probe_url=$2
	shift 2
	local test_flag="probe_${node_id}_$$"
	local _address _port curlx _username _password _tmp_port pid_file
	local _type=$(config_n_get "$node_id" type | tr 'A-Z' 'a-z')

	[ -n "${_type}" ] && {
		if [ "${_type}" == "socks" ]; then
			# 防止socks节点密码包含 #、% 等字符，将地址和认证信息分开传递
			_address=$(config_n_get "$node_id" address)
			_port=$(config_n_get "$node_id" port)
			[ -n "$_address" ] && [ -n "$_port" ] || { echo 0; return 1; }
			case "$_address" in
				\[*\]) ;;
				*:*) _address="[$_address]" ;;
			esac
			curlx="socks5h://${_address}:${_port}"
			_username=$(config_n_get "$node_id" username)
			_password=$(config_n_get "$node_id" password)
		else
			# 与其他临时节点测试互斥分配端口和启动代理，避免端口尚未监听时被重复选中。
			exec 8>"${LOCK_PATH}/${CONFIG}_socks_auto_switch_test.lock"
			flock -x 8 || { echo 0; return 1; }
			mkdir -p "$TMP_BIN_PATH" || { echo 0; return 1; }
			_tmp_port=$(get_new_port $((48900 + $$ % 201)) tcp,udp) || { echo 0; return 1; }
			NO_REC_PROCESS=1 /usr/share/${CONFIG}/app.sh run_socks flag="$test_flag" node="$node_id" bind=127.0.0.1 socks_port="$_tmp_port" config_file="${test_flag}.json" 8>&-
			curlx="socks5h://127.0.0.1:${_tmp_port}"
		fi
		sleep 2s 8>&-
		# 监听就绪后释放启动锁，后续测试会通过端口占用检查避开当前端口。
		# 尚未监听或启动失败时，持锁到本次测试清理结束。
		if [ "$_type" != "socks" ] && [ "$(check_port_exists "$_tmp_port" tcp)" -gt 0 ]; then
			flock -u 8
			exec 8>&-
		fi
		# 预热代理链路，减轻首次请求的冷启动影响，提高部分节点的测试成功率和延迟稳定性
		if [ "${_type}" == "socks" ] && [ -n "${_username}" ] && [ -n "${_password}" ]; then
			curl --connect-timeout 3 --max-time 5 -o /dev/null -I -sk -A 'Mozilla/5.0' --proxy-user "${_username}:${_password}" -x "$curlx" "$probe_url" >/dev/null 2>&1
			if ! result=$(curl --connect-timeout 3 -o /dev/null -sk -A 'Mozilla/5.0' --proxy-user "${_username}:${_password}" -x "$curlx" "$@" "${probe_url}"); then
				[ "${KEEP_PARTIAL}" = "1" ] || result=0
			fi
		else
			curl --connect-timeout 3 --max-time 5 -o /dev/null -I -sk -A 'Mozilla/5.0' -x "$curlx" "$probe_url" >/dev/null 2>&1
			if ! result=$(curl --connect-timeout 3 -o /dev/null -sk -A 'Mozilla/5.0' -x "$curlx" "$@" "${probe_url}"); then
				[ "${KEEP_PARTIAL}" = "1" ] || result=0
			fi
		fi
		# 结束 SS 插件进程
		if [ "$_type" != "socks" ]; then
			pid_file="${TMP_PATH}/${test_flag}_plugin.pid"
			[ -s "$pid_file" ] && kill -9 "$(head -n 1 "$pid_file")" >/dev/null 2>&1
			busybox pgrep -af "${TMP_PATH}/${test_flag}[._]" | awk '! /test\.sh/{print $1}' | xargs -r kill -9 >/dev/null 2>&1
			rm -f "$TMP_PATH/${test_flag}".* "$TMP_PATH/${test_flag}"_*.*
		fi
	}
	printf '%s' "$result"
)

url_test_node() {
	local node_id=$1
	local probeUrl
	probeUrl=$(config_n_get @global_other[0] url_test_url https://www.google.com/generate_204)
	node_probe "$node_id" "$probeUrl" --max-time 5 -I -w "%{http_code}:%{time_pretransfer}:%{time_starttransfer}"
}

speed_test_node() {
	local node_id=$1
	# Cloudflare 测速文件 99MB（其 __down 端点 bytes 上限为 <100000000，超限返回 403）。
	# 千兆下约 0.8s 完成。KEEP_PARTIAL=1：curl 因 --max-time 超时（退出码 28）时仍会输出
	# -w 统计行（含已下载的部分 size_download），node_probe 保留该部分结果，
	# 慢于 99MB/20s（约 40Mbps）的节点显示 20 秒内实测的部分速度而非 Timeout；
	# 连接完全失败时 curl 输出 000:0:...，前端仍显示 Timeout。
	# 速度由 size_download / (time_total - time_starttransfer) 计算。
	export KEEP_PARTIAL=1
	node_probe "$node_id" "https://speed.cloudflare.com/__down?bytes=99000000" --max-time 20 -w "%{http_code}:%{size_download}:%{time_starttransfer}:%{time_total}"
	unset KEEP_PARTIAL
}

arg1=$1
shift
case $arg1 in
test_url)
	test_url "$@"
	;;
url_test_node)
	url_test_node "$@"
	;;
speed_test_node)
	speed_test_node "$@"
	;;
esac
