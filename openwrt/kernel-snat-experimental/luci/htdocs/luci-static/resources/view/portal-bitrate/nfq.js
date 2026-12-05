'use strict';
'require view';
'require rpc';
'require poll';
'require ui';

var callStatus = rpc.declare({ object: 'portal-bitrate-nfq', method: 'status', expect: {} });
var callProfile = rpc.declare({ object: 'portal-bitrate-nfq', method: 'profile', params: [ 'profile', 'experimental' ], expect: {} });
var callBoot = rpc.declare({ object: 'portal-bitrate-nfq', method: 'autostart', params: [ 'enabled' ], expect: {} });
var callStart = rpc.declare({ object: 'portal-bitrate-nfq', method: 'start', params: [ 'disconnected' ], expect: {} });
var callStop = rpc.declare({ object: 'portal-bitrate-nfq', method: 'stop', params: [ 'disconnected' ], expect: {} });

return view.extend({
	load: function() { return callStatus(); },

	confirmAction: function(title, message, action) {
		ui.showModal(title, [ E('p', {}, message), E('div', { 'class': 'right' }, [
			E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, '取消'), ' ',
			E('button', { 'class': 'cbi-button cbi-button-action', 'click': function() {
				ui.hideModal(); action();
			} }, '确认')
		]) ]);
	},

	call: function(action) {
		var self = this;
		this.pending = true;
		this.update(this.latest);
		return action().then(function(result) {
			if (!result.ok) throw new Error(result.error || '操作失败');
			if (result.message) ui.addNotification(null, E('p', {}, result.message), 'info');
			return callStatus();
		}).then(function(data) { self.update(data); }).catch(function(error) {
			ui.addNotification(null, E('p', {}, error.message || String(error)), 'danger');
		}).finally(function() { self.pending = false; self.update(self.latest); });
	},

	setProfile: function() {
		var self = this, profile = this.profile.value;
		if (profile === '65') return this.call(function() { return callProfile(profile, 0); });
		this.confirmAction('确认实验档位', profile + ' Mbps 没有独立的验证记录。更高码率可能增加卡顿和延迟；请在断开串流后测试画面与按键。',
			function() { self.call(function() { return callProfile(profile, 1); }); });
	},

	run: function(action) {
		var self = this;
		this.confirmAction(action === 'start' ? '启动内核中继' : '停止内核中继',
			'请先在 Portal 上断开串流。确认后会改变设备之间的局域网连接路径。',
			function() { self.call(function() { return action === 'start' ? callStart(1) : callStop(1); }); });
	},

	update: function(data) {
		if (!data || !data.ok) return;
		this.latest = data;
		var blocked = this.readonly || this.pending;
		var idle = !data.busy && !data.namespace_present && !data.lock_present && !data.recovery_required;
		this.profile.disabled = blocked || !idle;
		this.saveProfile.disabled = blocked || !idle;
		this.boot.disabled = blocked;
		this.start.disabled = blocked || !idle || !data.validated_transport_65 || data.original_enabled;
		this.stop.disabled = blocked || !data.busy;
		this.state.textContent = data.busy ? ({ starting: '正在启动', running: '运行中', stopping: '正在停止并恢复' }[data.state] || data.state) :
			(data.recovery_required || data.namespace_present || data.lock_present ? '需要检查恢复状态' : '已停止');
		this.running.textContent = data.running_profile ? data.running_profile + ' Mbps' : '—';
		this.selected.textContent = data.selected_profile + ' Mbps' + (data.experimental ? '（实验档位，未记录独立验证）' : '');
		this.base.textContent = data.validated_transport_65 ? '65 Mbps 基线已验证' : '缺少匹配的 65 Mbps 基线';
		this.modified.textContent = String(data.modified || 0);
		this.bootState.textContent = data.autostart ? '已开启' : '已关闭';
		this.message.textContent = data.error || (data.original_enabled ? '原版服务已启用；请先关闭原版服务及其自启。' :
			(data.recovery_required ? '恢复未完成，请检查状态后再操作。' : '修改计数只表示匹配了启动请求；画面、操作及实际码率需要在设备上确认。'));
		if (!this.profileTouched) this.profile.value = data.selected_profile;
	},

	render: function(data) {
		var self = this;
		this.readonly = !L.hasViewPermission();
		this.profileTouched = false;
		this.state = E('strong'); this.running = E('span'); this.selected = E('span');
		this.base = E('span'); this.modified = E('span'); this.bootState = E('span');
		this.message = E('p', { 'role': 'status', 'aria-live': 'polite' });
		this.profile = E('select', { 'class': 'cbi-input-select', 'change': function() { self.profileTouched = true; } }, [
			E('option', { 'value': '65' }, '65 Mbps（推荐起点）'),
			E('option', { 'value': '100' }, '100 Mbps（实验）'),
			E('option', { 'value': '150' }, '150 Mbps（实验）'),
			E('option', { 'value': '200' }, '200 Mbps（实验）') ]);
		this.saveProfile = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button',
			'click': function() { self.setProfile(); } }, '保存档位');
		this.boot = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button', 'click': function() {
			var enabled = self.latest && self.latest.autostart ? 0 : 1;
			self.call(function() { return callBoot(enabled); });
		} }, '切换开机自启');
		this.start = E('button', { 'class': 'cbi-button cbi-button-apply', 'type': 'button', 'click': function() { self.run('start'); } }, '启动中继');
		this.stop = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button', 'click': function() { self.run('stop'); } }, '停止并恢复');
		function row(label, value) { return E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td' }, label), E('td', { 'class': 'td' }, value) ]); }
		var page = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, 'PS Portal 内核中继'),
			E('p', {}, '独立实验方案：两端串流经过本路由器。目标码率不等于实际视频码率。'),
			E('p', {}, [ E('a', { 'href': L.url('admin/services/portal-bitrate') }, '上游原版中继设置') ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, '运行状态'),
				E('table', { 'class': 'table' }, [ row('服务', this.state), row('运行档位', this.running),
					row('已保存档位', this.selected), row('连接验证', this.base),
					row('已修改启动请求', this.modified), row('开机自启', this.bootState) ]), this.message ]),
			E('div', { 'class': 'cbi-section' }, [ E('h3', {}, '档位与启动'),
				E('p', {}, '请先断开串流并停止中继，再选择档位；重新启动及重新连接后生效。100/150/200 Mbps 为实验档位，需分别在本设备验证。'),
				E('p', {}, [ this.profile, ' ', this.saveProfile ]),
				E('p', {}, [ this.start, ' ', this.stop ]),
				E('p', {}, [ this.boot, '　', '开机自启单独保存；重启后需重新检查连接。' ]) ])
		]);
		this.update(data);
		poll.add(function() { return callStatus().then(function(result) {
			if (!result.ok) throw new Error(result.error || '状态读取失败');
			self.update(result);
		}).catch(function() { self.state.textContent = '状态暂时不可用';
			[self.start, self.stop, self.saveProfile, self.boot].forEach(function(button) { button.disabled = true; }); }); }, 3);
		return page;
	},
	handleSaveApply: null, handleSave: null, handleReset: null
});
