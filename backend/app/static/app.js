const pages = ["login","dashboard","devices","alerts","analytics","settings","map"]; 
function showPage(name){
	pages.forEach(p=>{
		const el = document.getElementById(p);
		if(!el) return;
		el.classList.toggle('hidden', p!==name);
	});
}
function token(){return localStorage.getItem('token')||''}
function authHeaders(){return token()?{Authorization:`Bearer ${token()}`}:{}}
function ensureAuth(page){
	if(page!=="login" && !token()){
		location.hash = '#/login';
		return false;
	}
	return true;
}
function route(){
	const hash = window.location.hash || '#/login';
	let page = hash.replace('#/','');
	if(page==='logout'){localStorage.removeItem('token'); page='login'}
	if(page.startsWith('device/')){
		const id = page.split('/')[1];
		showPage('deviceDetails');
		if(!ensureAuth('deviceDetails')) return;
		loadDeviceDetail(id);
		return;
	}
	if(!pages.includes(page)) page='login';
	if(!ensureAuth(page)) return;
	showPage(page);
	// highlight nav
	document.querySelectorAll('.nav-item').forEach(a=>{
		try{ const href = a.getAttribute('href')||''; a.classList.toggle('active', href.endsWith('/'+page)); }catch(e){}
	});
	// refresh auth status badge
	try{ fetch('/auth/status').then(r=>r.ok? r.json() : null).then(j=>{
		if(j && j.token_present){
			const b = document.getElementById('userBadge');
			if(b){ b.textContent = j.masked_token || 'user'; b.classList.remove('hidden'); }
			const lo = document.getElementById('logoutBtn'); if(lo) lo.classList.remove('hidden');
		}
	}).catch(()=>{});
	}catch(e){}
	if(page==='dashboard') loadDashboard();
	if(page==='dashboard'){
		loadDashboard();
		try{ loadConnectedDevices(); }catch(e){}
	}
	if(page==='devices') loadDevices();
	if(page==='alerts') loadAlerts();
	if(page==='map') loadMap();
	if(page==='analytics') loadCharts();
}
window.addEventListener('hashchange', route);
window.addEventListener('load', route);

// Login
const loginForm = document.getElementById('loginForm');
if(loginForm){
	loginForm.addEventListener('submit', async (e)=>{
		e.preventDefault();
		const username = document.getElementById('username').value;
		const password = document.getElementById('password').value;
		try{
			const res = await fetch('/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password})});
			if(!res.ok){throw new Error('Bad credentials')}
			const data = await res.json();
			localStorage.setItem('token', data.token);
			// show user in topbar
			try{ document.getElementById('userBadge').textContent = username; document.getElementById('userBadge').classList.remove('hidden'); document.getElementById('logoutBtn').classList.remove('hidden'); }catch(e){}
			location.hash = '#/dashboard';
		}catch(err){
			document.getElementById('loginError').textContent = 'Login failed — check credentials';
		}
	});
}

let devPage=1, actPage=1, alPage=1; const perPage=50;
// Live AP-connected clients cache: maps mac -> {data, lastSeen}
const connectedClients = new Map();
const CONNECTED_TTL_MS = 15000; // consider client disconnected after 15s without sighting

function _pruneConnectedClients(){
	const now = Date.now();
	for(const [mac, entry] of connectedClients.entries()){
		if(now - entry.lastSeen > CONNECTED_TTL_MS){
			connectedClients.delete(mac);
		}
	}
}

function _renderConnectedList(){
	const ul = document.getElementById('connectedList'); if(!ul) return;
	ul.innerHTML = '';
	// sort by most recent sighting
	const items = Array.from(connectedClients.values()).sort((a,b)=> b.lastSeen - a.lastSeen).map(e=>e.data);
	if(items.length===0){ const li = document.createElement('li'); li.textContent='No devices connected'; ul.appendChild(li); return; }
	items.forEach(d=>{
		const li = document.createElement('li'); li.className = 'connected-list-item';
		const mac = document.createElement('div'); mac.className='mac'; mac.textContent = d.mac || '—';
		const meta = document.createElement('div'); meta.className='meta';
		const vendor = d.vendor || 'Unknown';
		const ip = d.ip ? ` • ${d.ip}` : '';
		const last = d._lastSeen? ` • ${new Date(d._lastSeen).toLocaleTimeString()}` : '';
		meta.textContent = `${vendor}${ip}${last}`;
		li.appendChild(mac); li.appendChild(meta);
		if(d.device_id){ li.addEventListener('click', ()=>{ location.hash = `#/device/${d.device_id}`; }); }
		ul.appendChild(li);
	});
}

async function loadDashboard(){
	try{
		const res = await fetch(`/analytics`,{headers:authHeaders()});
		const a = await res.json();
		document.getElementById('activeDevices').textContent = a.active_devices ?? a.active_clients ?? 0;
		document.getElementById('maliciousDevices').textContent = a.malicious_devices ?? a.threat_levels?.high ?? 0;
		document.getElementById('probesHour').textContent = a.probes_last_hour ?? a.total_probes ?? 0;
		document.getElementById('probesDay').textContent = a.probes_last_day ?? a.total_probes ?? 0;
		// load top vendors for dashboard
		try{ loadVendors(); }catch(e){}
		const q = encodeURIComponent(document.getElementById('activitySearch').value||'');
		document.getElementById('actPage').textContent = actPage;
		const act = await (await fetch(`/activity?q=${q}&page=${actPage}&per_page=${perPage}`,{headers:authHeaders()})).json();
		const tbody = document.querySelector('#activityTable tbody');
		tbody.innerHTML = '';
		act.forEach(p=>{
			const tr = document.createElement('tr');
			tr.innerHTML = `<td>${new Date(p.timestamp).toLocaleString()}</td><td>${p.device_mac||''}</td><td>${p.ssid_probe||''}</td><td>${p.rssi??''}</td>`;
			tbody.appendChild(tr);
		});
	}catch(e){console.error(e)}
}

// Load top vendors from analytics series and render clickable list
async function loadVendors(){
	try{
		const status = await (await fetch('/auth/status')).json().catch(()=>null);
		const ul = document.getElementById('vendorList');
		if(!ul) return;
		if(!status || !status.token_present){
			ul.innerHTML = '';
			const li = document.createElement('li'); li.textContent = 'Sign in to view vendors'; ul.appendChild(li);
			return;
		}
		const resp = await fetch('/analytics/series',{headers:authHeaders()});
		if(!resp.ok){
			ul.innerHTML = '';
			const li = document.createElement('li'); li.textContent = 'Unable to load vendors'; ul.appendChild(li);
			return;
		}
		const data = await resp.json();
		const vendors = data.top_vendors || [];
		ul.innerHTML = '';
		if(!vendors.length){
			const li = document.createElement('li'); li.textContent = 'No vendors'; ul.appendChild(li); return;
		}
		vendors.slice(0,12).forEach(v=>{
			const name = v[0] || 'Unknown';
			const count = v[1] || 0;
			const li = document.createElement('li');
			li.innerHTML = `${escapeHtml(name)} <span class="count">${count}</span>`;
			li.addEventListener('click', ()=>{
				const search = document.getElementById('devicesSearch');
				if(search){ search.value = name; }
				devPage = 1;
				location.hash = '#/devices';
				setTimeout(()=>{ try{ loadDevices(); }catch(e){} }, 200);
			});
			ul.appendChild(li);
		});
	}catch(e){ console.debug('loadVendors', e); const ul = document.getElementById('vendorList'); if(ul){ ul.innerHTML=''; const li=document.createElement('li'); li.textContent='Error loading vendors'; ul.appendChild(li);} }
}

// Load recent/connected devices (most recently seen). Renders compact list in dashboard.
async function loadConnectedDevices(){
	try{
		const ul = document.getElementById('connectedList'); if(!ul) return;
		const status = await (await fetch('/auth/status')).json().catch(()=>null);
		if(!status || !status.token_present){ ul.innerHTML=''; const li=document.createElement('li'); li.textContent='Sign in to view devices'; ul.appendChild(li); return; }
		// Try to load AP-connected clients
		const resp = await fetch('/ap/clients', {headers: authHeaders()});
		if(resp.ok){
			const apClients = await resp.json();
			if(Array.isArray(apClients)){
				const now = Date.now();
				// update cache with seen clients
				apClients.forEach(d=>{
					if(!d || !d.mac) return;
					const mac = d.mac;
					// attach internal lastSeen for rendering convenience
					d._lastSeen = now;
					connectedClients.set(mac, {data: d, lastSeen: now});
				});
				// prune expired
				_pruneConnectedClients();
				// render from cache so disconnected clients disappear when TTL expires
				_renderConnectedList();
				return;
			}
		}
		// If no AP clients available, clear cache and fallback to DB devices
		connectedClients.clear();
		const resp2 = await fetch(`/devices?per_page=8`,{headers:authHeaders()});
		if(!resp2.ok){ ul.innerHTML=''; const li=document.createElement('li'); li.textContent='Unable to load devices'; ul.appendChild(li); return; }
		const devices = await resp2.json();
		if(!Array.isArray(devices) || devices.length===0){ ul.innerHTML=''; const li = document.createElement('li'); li.textContent = 'No devices'; ul.appendChild(li); return; }
		ul.innerHTML='';
		devices.forEach(d=>{
			const li = document.createElement('li'); li.className = 'connected-list-item';
			const mac = document.createElement('div'); mac.className='mac'; mac.textContent = d.mac || d.device_mac || '—';
			const meta = document.createElement('div'); meta.className='meta'; meta.textContent = `${d.vendor||'Unknown'} • ${((d.suspicion_score||0)*100).toFixed(0)}%`;
			li.appendChild(mac); li.appendChild(meta);
			li.addEventListener('click', ()=>{ location.hash = `#/device/${d.id}`; });
			ul.appendChild(li);
		});
	}catch(e){ console.debug('loadConnectedDevices', e); const ul=document.getElementById('connectedList'); if(ul){ ul.innerHTML=''; const li=document.createElement('li'); li.textContent='Error loading devices'; ul.appendChild(li);} }
}

function escapeHtml(str){
	return String(str).replace(/[&<>"']/g, s=>({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":"&#39;" })[s]);
}

// Download helper that includes auth headers and triggers a client download
async function downloadCSV(url, filename){
	try{
		if(!token()){
			alert('You must be signed in to download exports');
			location.hash = '#/login';
			return;
		}
		const resp = await fetch(url, {headers: authHeaders()});
		if(!resp.ok){
			if(resp.status === 401){
				alert('Unauthorized — please sign in');
				localStorage.removeItem('token');
				updateExportButtons();
				location.hash = '#/login';
				return;
			}
			alert('Download failed: ' + resp.status + ' ' + resp.statusText);
			return;
		}
		const blob = await resp.blob();
		const link = document.createElement('a');
		const href = URL.createObjectURL(blob);
		link.href = href;
		link.download = filename;
		document.body.appendChild(link);
		link.click();
		link.remove();
		setTimeout(()=> URL.revokeObjectURL(href), 5000);
	}catch(e){
		console.error('downloadCSV', e);
		alert('Error downloading file');
	}
}

function isAuthenticated(){
	return !!token();
}

function updateExportButtons(){
	const ed = document.getElementById('exportDevicesBtn');
	if(ed) ed.disabled = !isAuthenticated();
	const ea = document.getElementById('exportAlertsBtn');
	if(ea) ea.disabled = !isAuthenticated();
}

async function loadDevices(){
	try{
		const q = encodeURIComponent(document.getElementById('devicesSearch').value||'');
		document.getElementById('devPage').textContent = devPage;
		const devices = await (await fetch(`/devices?q=${q}&page=${devPage}&per_page=${perPage}`,{headers:authHeaders()})).json();
		const tbody = document.querySelector('#devicesTable tbody');
		tbody.innerHTML = '';
		devices.forEach(d=>{
			const tr = document.createElement('tr');
			tr.style.cursor = 'pointer';
			tr.addEventListener('click', ()=>{ location.hash = `#/device/${d.id}`; });
			const actions = `<button data-act="bl" data-id="${d.id}" onclick="event.stopPropagation()">Blacklist</button> <button data-act="wl" data-id="${d.id}" onclick="event.stopPropagation()">Whitelist</button>`;
			tr.innerHTML = `<td>${d.mac}</td><td>${d.vendor||''}</td><td>${d.device_type||''}</td><td>${d.status||''}</td><td>${new Date(d.last_seen).toLocaleString()}</td><td>${(d.suspicion_score||0).toFixed(2)} ${actions}</td>`;
			tbody.appendChild(tr);
		});
		tbody.querySelectorAll('button').forEach(b=>{
			b.addEventListener('click', async ()=>{
				const id = b.getAttribute('data-id');
				const act = b.getAttribute('data-act');
				const url = act==='bl'?`/devices/${id}/blacklist`:`/devices/${id}/whitelist`;
				await fetch(url,{method:'POST',headers:authHeaders()});
				loadDevices();
			});
		});
		let tools = document.getElementById('deviceTools');
		if(!tools){
			tools = document.createElement('div');
			tools.id = 'deviceTools';
			document.getElementById('devices').prepend(tools);
		}
		tools.innerHTML = `<button id="exportDevicesBtn">Export Devices CSV</button>`;
		document.getElementById('exportDevicesBtn').addEventListener('click', async ()=>{
			await downloadCSV('/export/devices.csv','devices.csv');
		});
	}catch(e){console.error(e)}
}

async function loadDeviceDetail(id){
	try{
		const dev = await (await fetch(`/devices/${id}`,{headers:authHeaders()})).json();
		document.getElementById('ddHeader').textContent = `Device ${dev.mac}`;
		document.getElementById('ddMeta').textContent = `Vendor: ${dev.vendor||''} | Type: ${dev.device_type||''} | Score: ${(dev.suspicion_score||0).toFixed(2)}`;
		// show user badge if token present
		try{ const saved = localStorage.getItem('token'); if(saved){ document.getElementById('userBadge').classList.remove('hidden'); document.getElementById('logoutBtn').classList.remove('hidden'); } }catch(e){}
		// Notes editor
		let notesEl = document.getElementById('ddNotes');
		if(!notesEl){
			notesEl = document.createElement('div');
			notesEl.id = 'ddNotes';
			notesEl.innerHTML = `<textarea id="notesText" placeholder="Notes..." rows="3"></textarea> <button id="saveNotes">Save Notes</button>`;
			document.getElementById('deviceDetails').insertBefore(notesEl, document.getElementById('ddProbes').parentElement);
		}
		document.getElementById('notesText').value = dev.notes||'';
		document.getElementById('saveNotes').onclick = async ()=>{
			await fetch(`/devices/${id}`,{method:'PATCH',headers:{...authHeaders(),'Content-Type':'application/json'},body:JSON.stringify({notes: document.getElementById('notesText').value})});
			alert('Notes saved');
		};
		const probes = await (await fetch(`/devices/${id}/probes`,{headers:authHeaders()})).json();
		const pbody = document.querySelector('#ddProbes tbody');
		pbody.innerHTML = '';
		probes.forEach(p=>{
			const tr = document.createElement('tr');
			tr.innerHTML = `<td>${new Date(p.timestamp).toLocaleString()}</td><td>${p.ssid_probe||''}</td><td>${p.rssi??''}</td>`;
			pbody.appendChild(tr);
		});
		const alerts = await (await fetch(`/devices/${id}/alerts`,{headers:authHeaders()})).json();
		const abody = document.querySelector('#ddAlerts tbody');
		abody.innerHTML = '';
		alerts.forEach(a=>{
			const tr = document.createElement('tr');
			tr.innerHTML = `<td>${new Date(a.timestamp).toLocaleString()}</td><td>${a.type}</td><td>${a.severity}</td><td>${a.message}</td>`;
			abody.appendChild(tr);
		});
	}catch(e){console.error(e)}
}

async function loadAlerts(){
	try{
		const sev = encodeURIComponent(document.getElementById('alertsSeverity').value||'');
		document.getElementById('alPage').textContent = alPage;
		const alerts = await (await fetch(`/alerts?severity=${sev}&page=${alPage}&per_page=${perPage}`,{headers:authHeaders()})).json();
		const tbody = document.querySelector('#alertsTable tbody');
		tbody.innerHTML = '';
		alerts.forEach(a=>{
			const tr = document.createElement('tr');
			tr.innerHTML = `<td>${new Date(a.timestamp).toLocaleString()}</td><td>${(a.device_id??'')}</td><td>${a.type}</td><td>${a.severity}</td><td>${a.message}</td>`;
			tbody.appendChild(tr);
		});
		let tools = document.getElementById('alertsTools');
		if(!tools){
			tools = document.createElement('div');
			tools.id = 'alertsTools';
			document.getElementById('alerts').prepend(tools);
		}
		tools.innerHTML = `<button id="exportAlertsBtn">Export Alerts CSV</button>`;
		document.getElementById('exportAlertsBtn').addEventListener('click', async ()=>{
			await downloadCSV('/export/alerts.csv','alerts.csv');
		});
	}catch(e){console.error(e)}
}

let map, markersLayer, heatLayer, heatOn=false;
async function loadMap(){
	try{
		if(!map){
			map = L.map('mapContainer').setView([0,0], 2);
			L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {maxZoom: 19, attribution: '&copy; OpenStreetMap'}).addTo(map);
			markersLayer = L.layerGroup().addTo(map);
			document.getElementById('toggleHeat').addEventListener('click', ()=>{
				heatOn = !heatOn; renderMapLayers();
			});
		}
		const geo = await (await fetch('/geo/devices',{headers:authHeaders()})).json();
		renderMapLayers(geo);
	}catch(e){console.error(e)}
}

function renderMapLayers(geo){
	if(!geo){return}
	markersLayer.clearLayers();
	if(heatLayer){map.removeLayer(heatLayer); heatLayer=null}
	const heatPoints=[];
	geo.features.forEach(f=>{
		const [lon, lat] = f.geometry.coordinates;
		const props = f.properties;
		const marker = L.marker([lat, lon]);
		marker.bindPopup(`<b>${props.mac}</b><br/>Vendor: ${props.vendor||''}<br/>Score: ${(props.score||0).toFixed(2)}`);
		markersLayer.addLayer(marker);
		const intensity = Math.max(0.1, Math.min(1.0, props.score||0));
		heatPoints.push([lat, lon, intensity]);
	});
	if(heatOn && heatPoints.length){
		heatLayer = L.heatLayer(heatPoints, {radius: 25, blur: 15, maxZoom: 17}).addTo(map);
	}
	if(geo.features.length){
		const bounds = L.featureGroup(markersLayer.getLayers()).getBounds();
		map.fitBounds(bounds.pad(0.2));
	}
}

// Pagination controls
const devPrev = document.getElementById('devPrev'); if(devPrev){devPrev.addEventListener('click', ()=>{devPage=Math.max(1,devPage-1); loadDevices();})}
const devNext = document.getElementById('devNext'); if(devNext){devNext.addEventListener('click', ()=>{devPage=devPage+1; loadDevices();})}
const actPrev = document.getElementById('actPrev'); if(actPrev){actPrev.addEventListener('click', ()=>{actPage=Math.max(1,actPage-1); loadDashboard();})}
const actNext = document.getElementById('actNext'); if(actNext){actNext.addEventListener('click', ()=>{actPage=actPage+1; loadDashboard();})}
const alPrev = document.getElementById('alPrev'); if(alPrev){alPrev.addEventListener('click', ()=>{alPage=Math.max(1,alPage-1); loadAlerts();})}
const alNext = document.getElementById('alNext'); if(alNext){alNext.addEventListener('click', ()=>{alPage=alPage+1; loadAlerts();})}

// Settings form
async function loadSettings(){
	try{
		const s = await (await fetch('/settings',{headers:authHeaders()})).json();
		document.getElementById('setYellow').value = s.anomaly_yellow;
		document.getElementById('setRed').value = s.anomaly_red;
		document.getElementById('setInterval').value = s.retrain_interval_sec;
		document.getElementById('setCont').value = s.anomaly_contamination;
		if(!vendorBox){
			vendorBox = document.createElement('div');
			vendorBox.innerHTML = `<h3>Vendor OUI Upload</h3><textarea id="vendorCsv" rows="6" placeholder="A1B2C3,Vendor Name"></textarea><br/><button id="uploadVendor">Upload</button><div id="vendorMsg"></div>`;
			document.getElementById('settings').appendChild(vendorBox);
			document.getElementById('uploadVendor').onclick = async ()=>{
				const csv = document.getElementById('vendorCsv').value;
				const res = await fetch('/vendor/oui',{method:'POST',headers:{...authHeaders(),'Content-Type':'application/json'},body:JSON.stringify({csv})});
				document.getElementById('vendorMsg').textContent = res.ok? 'Uploaded' : 'Failed';
			};
		}
	}catch(e){console.error(e)}
}
const settingsForm = document.getElementById('settingsForm');
if(settingsForm){
	settingsForm.addEventListener('submit', async (e)=>{
		e.preventDefault();
		const body = {
			anomaly_yellow: parseFloat(document.getElementById('setYellow').value),
			anomaly_red: parseFloat(document.getElementById('setRed').value),
			retrain_interval_sec: parseInt(document.getElementById('setInterval').value,10),
			anomaly_contamination: parseFloat(document.getElementById('setCont').value),
		};
		await fetch('/settings',{method:'POST',headers:{...authHeaders(),'Content-Type':'application/json'},body:JSON.stringify(body)});
		alert('Saved');
	});
}

// Events
const actSearch = document.getElementById('activitySearch');
if(actSearch){actSearch.addEventListener('input', ()=>loadDashboard())}
const devSearch = document.getElementById('devicesSearch');
if(devSearch){devSearch.addEventListener('input', ()=>loadDevices())}
const sevSelect = document.getElementById('alertsSeverity');
if(sevSelect){sevSelect.addEventListener('change', ()=>loadAlerts())}

// Load settings when opening settings page
const observer = new MutationObserver(()=>{
	if(!document.getElementById('settings').classList.contains('hidden')){
		loadSettings();
	}
});
observer.observe(document.body,{subtree:true, attributes:true, attributeFilter:['class']});

setInterval(()=>{
	const p = location.hash.replace('#/','');
	if(p==='dashboard') loadDashboard();
	if(p==='devices') loadDevices();
	if(p==='alerts') loadAlerts();
	if(p==='map') loadMap();
}, 5000);

// Device detail geo form
const geoForm = document.getElementById('geoForm');
if(geoForm){
	geoForm.addEventListener('submit', async (e)=>{
		e.preventDefault();
		const page = location.hash.replace('#/','');
		if(!page.startsWith('device/')) return;
		const id = page.split('/')[1];
		const latitude = parseFloat(document.getElementById('geoLat').value);
		const longitude = parseFloat(document.getElementById('geoLon').value);
		await fetch(`/devices/${id}/geo`,{method:'POST',headers:{...authHeaders(),'Content-Type':'application/json'},body:JSON.stringify({latitude, longitude})});
		alert('Location saved');
	});
}

let probesChart, alertsChart, vendorsChart;
async function loadCharts(){
	try{
		const data = await (await fetch('/analytics/series',{headers:authHeaders()})).json();
		const labels = data.probes_hourly.map(p=> new Date(p.t).toLocaleTimeString());
		const probeValues = data.probes_hourly.map(p=> p.v);
		const red = data.alerts_hourly.red.map(p=> p.v);
		const yellow = data.alerts_hourly.yellow.map(p=> p.v);
		const low = data.alerts_hourly.low.map(p=> p.v);
		const vlabels = data.top_vendors.map(v=> v[0]);
		const vdata = data.top_vendors.map(v=> v[1]);
		const ctx1 = document.getElementById('probesChart').getContext('2d');
		const ctx2 = document.getElementById('alertsChart').getContext('2d');
		const ctx3 = document.getElementById('vendorsChart').getContext('2d');
		if(probesChart) probesChart.destroy();
		if(alertsChart) alertsChart.destroy();
		if(vendorsChart) vendorsChart.destroy();
		probesChart = new Chart(ctx1, {type:'line', data:{labels, datasets:[{label:'Probes/hr', data:probeValues, borderColor:'#60a5fa', backgroundColor:'rgba(96,165,250,0.2)'}]}, options:{scales:{y:{beginAtZero:true}}}});
		alertsChart = new Chart(ctx2, {type:'line', data:{labels, datasets:[{label:'Red', data:red, borderColor:'#f87171'},{label:'Yellow', data:yellow, borderColor:'#fbbf24'},{label:'Low', data:low, borderColor:'#34d399'}]}, options:{scales:{y:{beginAtZero:true}}}});
		vendorsChart = new Chart(ctx3, {type:'bar', data:{labels:vlabels, datasets:[{label:'Devices', data:vdata, backgroundColor:'#93c5fd'}]}, options:{indexAxis:'y', scales:{x:{beginAtZero:true}}}});
	}catch(e){console.error(e)}
}
