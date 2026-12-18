/* File controls for the trusted local Owner UI. The Gateway owns all I/O. */
(() => {
  'use strict';
  if (location.pathname !== '/owner') return;
  const panel = document.getElementById('ownerFiles');
  if (!panel) return;
  const get = id => document.getElementById(id);
  const file = get('fileInput'), target = get('fileTarget'), status = get('fileStatus');
  let loaded = null, busy = false;
  const labels = {
    open: ['讀取', 'Read', 'Lire', '読み込み', 'Leer', 'पढ़ें'],
    create: ['新增', 'Create', 'Créer', '新規作成', 'Crear', 'बनाएँ'],
    replace: ['覆寫', 'Replace', 'Remplacer', '上書き', 'Reemplazar', 'बदलें'],
    remove: ['移至隔離區', 'Quarantine', 'Mettre en quarantaine', '隔離', 'Poner en cuarentena', 'क्वारंटीन'],
    download: ['下載', 'Download', 'Télécharger', 'ダウンロード', 'Descargar', 'डाउनलोड'],
    title: ['本機檔案', 'Local files', 'Fichiers locaux', 'ローカルファイル', 'Archivos locales', 'स्थानीय फ़ाइलें'],
    path: ['掛載路徑', 'Mounted path', 'Chemin monté', 'マウントパス', 'Ruta montada', 'माउंट पथ'],
    source: ['選擇檔案內容', 'Choose file contents', 'Choisir le contenu', '内容を選択', 'Elegir contenido', 'सामग्री चुनें'],
    confirm: ['移至隔離區？', 'Move to quarantine?', 'Mettre en quarantaine ?', '隔離しますか？', '¿Poner en cuarentena?', 'क्वारंटीन करें?'],
  };
  function translate() {
    const lang = Number(get('lang').value) || 0;
    for (const node of panel.querySelectorAll('[data-file-label]')) {
      node.textContent = labels[node.dataset.fileLabel][lang] || labels[node.dataset.fileLabel][1];
    }
  }
  get('lang').addEventListener('change', translate);
  translate();
  panel.hidden = false;
  function controls() {
    const ready = !busy && !!target.value.trim();
    const current = ready && loaded?.path === target.value.trim();
    get('fileRead').disabled = !ready;
    get('fileCreate').disabled = !ready || !file.files.length;
    get('fileReplace').disabled = !current || !file.files.length;
    get('fileDelete').disabled = !current;
    get('fileDownload').disabled = !current;
    target.disabled = file.disabled = busy;
    panel.setAttribute('aria-busy', String(busy));
  }
  function show(text) { status.textContent = text; }
  function reset() { loaded = null; show(''); controls(); }
  async function materialize(picked) {
    if (picked.size > 8 * 1024 * 1024) throw Error('RESOURCE_TOO_LARGE (8 MiB)');
    const bytes = new Uint8Array(await picked.arrayBuffer());
    let binary = '';
    for (let i = 0; i < bytes.length; i += 16384) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 16384));
    }
    return btoa(binary);
  }
  async function execute(action) {
    const path = target.value.trim();
    if (busy || !path) return;
    const version = loaded?.path === path ? loaded.version : null;
    if ((action === 'replace' || action === 'delete') && !version) return;
    const picked = file.files[0];
    if ((action === 'create' || action === 'replace') && !picked) return;
    if (action === 'delete' &&
        !window.confirm((labels.confirm[Number(get('lang').value)] || labels.confirm[1]) + '\n' + path)) return;
    busy = true;
    controls();
    try {
      let result;
      if (action === 'read') {
        const output = await command('read', 'file', path);
        if (typeof output.content_base64 !== 'string' || !/^[0-9a-f]{64}$/.test(output.version)) {
          throw Error('INVALID_RESPONSE');
        }
        loaded = {...output, path};
        result = loaded;
        show(`${result.bytes} B · SHA-256 ${result.version}`);
      } else {
        let options, verb = 'write';
        if (action === 'delete') {
          verb = 'delete';
          options = {confirm: true, expected_version: version};
        } else {
          const data = await materialize(picked);
          options = action === 'create' ? {create: true, data} : {expected_version: version, data};
        }
        // Refresh the audit view independently. Failure to load logs does not
        // turn a confirmed file operation into a failure or trigger a retry.
        result = await command(verb, 'file', path, options);
        loaded = null;
        file.value = '';
        show(action === 'delete' ? 'OK' : `OK · ${result.bytes} B · SHA-256 ${result.version}`);
        syncLogs().catch(() => {});
      }
    } catch (error) {
      loaded = null;
      show(error.message || 'IO_ERROR');
    } finally {
      busy = false;
      controls();
    }
  }
  target.addEventListener('input', reset);
  file.addEventListener('change', controls);
  for (const [id, action] of [['fileRead', 'read'], ['fileCreate', 'create'], ['fileReplace', 'replace'], ['fileDelete', 'delete']]) {
    get(id).addEventListener('click', () => execute(action));
  }
  get('fileDownload').addEventListener('click', () => {
    if (!loaded || loaded.path !== target.value.trim()) return;
    const bytes = Uint8Array.from(atob(loaded.content_base64), c => c.charCodeAt(0));
    const url = URL.createObjectURL(new Blob([bytes]));
    const link = document.createElement('a');
    link.href = url;
    link.download = loaded.path.split('/').at(-1);
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  controls();
})();
