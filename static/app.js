(() => {
  const state = {
    algorithm: "ML-DSA-65",
    algoStatus: {},
    signMode: "server",
    verifyMode: "active",
    signFile: null,
    lastSigned: null,
    verifyFile: null,
    verifySigFile: null,
    verifySigB64: null,
    verifyPubFile: null,
    verifyCertText: null,
    tamperFile: null,
    lastMatrix: null,
    issuedIdentity: null,
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined) return "-";
    return `${Number(bytes).toLocaleString("id-ID")} B`;
  }

  function showError(id, msg) {
    const el = $(id);
    if (!msg) {
      el.textContent = "";
      el.classList.add("hidden");
      return;
    }
    el.textContent = `ERROR: ${msg}`;
    el.classList.remove("hidden");
  }

  function setBusy(btn, busy, busyLabel) {
    if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
    btn.disabled = busy;
    btn.textContent = busy ? busyLabel : btn.dataset.origLabel;
  }

  function b64ToBlob(b64, mime = "application/octet-stream") {
    const raw = atob(b64);
    const arr = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) arr[i] = raw.charCodeAt(i);
    return new Blob([arr], { type: mime });
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function makeSampleFile() {
    const text = [
      "DOKUMEN UJI TANDA TANGAN DIGITAL PQC",
      "Program Studi Informatika - Universitas Sebelas Maret",
      "Algoritma: ML-DSA-65 / SLH-DSA-SHA2-128s / RSA-2048 / ECDSA-P256",
      "Status: Dokumen asli sebelum pengujian integritas.",
    ].join("\n");
    return new File([text], "dokumen_uji_pqc.txt", { type: "text/plain" });
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${tabName}`);
    });
  }

  function updateAlgoUI() {
    document.querySelectorAll(".algo-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.algo === state.algorithm);
    });
    $("sign-algo-tag").textContent = state.algorithm;
    $("tamper-algo-tag").textContent = state.algorithm;
    $("id-algo").value = state.algorithm;

    const info = state.algoStatus[state.algorithm];
    const keyStatus = $("key-status");
    const dlBtn = $("btn-download-pub");
    if (!info) {
      keyStatus.textContent = "Memuat status...";
      dlBtn.disabled = true;
    } else if (info.has_keypair) {
      keyStatus.textContent = `${state.algorithm} · ${formatBytes(info.public_key_bytes)} · FP ${info.public_key_fingerprint}`;
      dlBtn.disabled = false;
    } else {
      keyStatus.textContent = `${state.algorithm} · Belum dibuat (klik Generate Keypair)`;
      dlBtn.disabled = true;
    }
  }

  async function refreshStatus() {
    try {
      const res = await fetch("/api/status");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Gagal memuat status.");
      state.algoStatus = {};
      data.algorithms.forEach((item) => {
        state.algoStatus[item.name] = item;
      });
      updateAlgoUI();
    } catch (err) {
      $("key-status").textContent = `Gagal memuat status: ${err.message}`;
    }
  }

  function updateSignCertBanner() {
    const banner = $("sign-cert-banner");
    if (state.signMode !== "certificate") {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    if (state.issuedIdentity) {
      const s = state.issuedIdentity.certificate.certificate_data.subject;
      const alg = state.issuedIdentity.certificate.certificate_data.subject_algorithm;
      banner.textContent = `PENANDA TANGAN: ${s.nama} (${s.nim}) · ${alg}`;
    } else {
      banner.textContent = "Belum ada sertifikat diterbitkan. Buat dulu di tab 03 IDENTITAS.";
    }
  }

  function setSignMode(mode) {
    state.signMode = mode;
    document.querySelectorAll("[data-sign-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.signMode === mode);
    });
    if (mode === "certificate" && state.issuedIdentity) {
      state.algorithm = state.issuedIdentity.certificate.certificate_data.subject_algorithm;
      updateAlgoUI();
    }
    updateSignCertBanner();
  }

  function setVerifyMode(mode) {
    state.verifyMode = mode;
    document.querySelectorAll("[data-verify-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.verifyMode === mode);
    });
    const labels = {
      active: "KUNCI AKTIF",
      custom_key: "FILE .PUB",
      certificate: "SERTIFIKAT .JSON",
    };
    $("verify-mode-tag").textContent = labels[mode] || mode;
    $("verify-pub-group").classList.toggle("hidden", mode !== "custom_key");
    $("verify-cert-group").classList.toggle("hidden", mode !== "certificate");
  }

  function bindDropzone(dropzoneId, inputId, onFile) {
    const dz = $(dropzoneId);
    const input = $(inputId);
    if (!dz || !input) return;

    dz.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        input.click();
      }
    });
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        onFile(e.dataTransfer.files[0]);
      }
    });
    input.addEventListener("change", () => {
      if (input.files && input.files[0]) {
        onFile(input.files[0]);
      }
    });
  }

  function setSignFile(file) {
    state.signFile = file;
    $("sign-file-label").textContent = file.name;
    $("sign-file-meta").textContent = formatBytes(file.size);
    $("sign-dropzone").classList.add("has-file");
    showError("sign-error", "");
  }

  function setVerifyFile(file) {
    state.verifyFile = file;
    $("verify-file-label").textContent = `${file.name} (${formatBytes(file.size)})`;
    $("verify-dropzone").classList.add("has-file");
    showError("verify-error", "");
  }

  function setVerifySig(file, b64, label) {
    state.verifySigFile = file;
    state.verifySigB64 = b64;
    $("verify-sig-label").textContent = label;
    $("verify-sig-dropzone").classList.add("has-file");
    showError("verify-error", "");
  }

  function setTamperFile(file) {
    state.tamperFile = file;
    $("tamper-file-label").textContent = `${file.name} (${formatBytes(file.size)})`;
    $("tamper-dropzone").classList.add("has-file");
    showError("tamper-error", "");
  }

  function renderSignResult(data) {
    const pubInfo = data.public_key_bytes ? formatBytes(data.public_key_bytes) : "Dari Sertifikat";
    $("sign-result").innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <span class="kv-k">ALGORITMA</span>
          <span class="kv-v">${escapeHtml(data.algorithm)}</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">WAKTU SIGN</span>
          <span class="kv-v">${escapeHtml(data.sign_ms)} ms</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">SIGNATURE</span>
          <span class="kv-v">${formatBytes(data.signature_bytes)}</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">PUBLIC KEY</span>
          <span class="kv-v">${pubInfo}</span>
        </div>
        <div class="kv-item full">
          <span class="kv-k">SHA-256 DOKUMEN</span>
          <span class="kv-v">${escapeHtml(data.sha256)}</span>
        </div>
      </div>
      <div class="btn-row">
        <button type="button" class="btn btn-outline btn-sm" id="btn-dl-sig">UNDUH .SIG</button>
        <button type="button" class="btn btn-outline btn-sm" id="btn-send-verify">KIRIM KE VERIFIKASI</button>
        <button type="button" class="btn btn-outline btn-sm" id="btn-send-tamper">UJI TAMPER</button>
      </div>
    `;

    $("btn-dl-sig").addEventListener("click", () => {
      const blob = b64ToBlob(data.signature_b64);
      downloadBlob(blob, `${data.filename}.${data.algorithm}.sig`);
    });

    $("btn-send-verify").addEventListener("click", () => {
      if (!state.lastSigned) return;
      setVerifyFile(state.lastSigned.file);
      setVerifySig(
        null,
        state.lastSigned.signature_b64,
        `${state.lastSigned.filename}.${state.lastSigned.algorithm}.sig (${formatBytes(state.lastSigned.signature_bytes)})`
      );
      if (state.lastSigned.signer_mode === "certificate" && state.issuedIdentity) {
        setVerifyMode("certificate");
        state.verifyCertText = JSON.stringify(state.issuedIdentity.certificate);
        $("verify-cert-label").textContent = `Sertifikat: ${state.issuedIdentity.certificate.certificate_data.subject.nama}`;
      } else {
        setVerifyMode("active");
      }
      $("btn-verify").focus();
    });

    $("btn-send-tamper").addEventListener("click", () => {
      if (!state.lastSigned) return;
      setTamperFile(state.lastSigned.file);
      switchTab("tamper");
    });
  }

  function renderVerifyResult(data) {
    const valid = Boolean(data.valid);
    const subjectRow = data.subject
      ? `<div class="kv-item full">
           <span class="kv-k">IDENTITAS PENANDA TANGAN</span>
           <span class="kv-v">${escapeHtml(data.subject.nama)} (${escapeHtml(data.subject.nim)}) · ${escapeHtml(data.serial_number || "")}</span>
         </div>`
      : "";

    $("verify-result").innerHTML = `
      <div class="verdict ${valid ? "verdict-valid" : "verdict-fail"}">
        ${valid ? "" : '<div class="verdict-stripe"></div>'}
        <div class="verdict-body">
          <div class="verdict-head">
            <span class="verdict-status">${valid ? "[ VALID ]" : "[ GAGAL ]"}</span>
            <span class="verdict-time">${escapeHtml(data.verify_ms)} ms</span>
          </div>
          <p class="verdict-reason">${escapeHtml(data.reason)}</p>
        </div>
      </div>
      <div class="kv-grid">
        <div class="kv-item">
          <span class="kv-k">BERKAS</span>
          <span class="kv-v">${escapeHtml(data.filename)}</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">ALGORITMA</span>
          <span class="kv-v">${escapeHtml(data.algorithm || "-")}</span>
        </div>
        ${subjectRow}
        <div class="kv-item full">
          <span class="kv-k">SHA-256 DOKUMEN</span>
          <span class="kv-v">${escapeHtml(data.document_sha256 || "-")}</span>
        </div>
      </div>
    `;
  }

  function renderTamperResult(data) {
    const c = data.cases;
    const cards = [
      {
        num: "01",
        title: c.original.label,
        valid: c.original.valid,
        ms: c.original.verify_ms,
        detail: c.original.detail,
        extra: `SHA-256:\n${c.original.sha256}`,
      },
      {
        num: "02",
        title: c.flip_1_byte.label,
        valid: c.flip_1_byte.valid,
        ms: c.flip_1_byte.verify_ms,
        detail: c.flip_1_byte.detail,
        extra: `SHA-256 BARU:\n${c.flip_1_byte.sha256}`,
      },
      {
        num: "03",
        title: c.wrong_key.label,
        valid: c.wrong_key.valid,
        ms: c.wrong_key.verify_ms,
        detail: c.wrong_key.detail,
        extra: `FP ASLI : ${c.wrong_key.orig_key_fp}\nFP SALAH: ${c.wrong_key.wrong_key_fp}`,
      },
    ];

    $("tamper-result").innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <span class="kv-k">BERKAS UJI</span>
          <span class="kv-v">${escapeHtml(data.filename)} (${formatBytes(data.file_bytes)})</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">ALGORITMA</span>
          <span class="kv-v">${escapeHtml(data.algorithm)} · PUB ${formatBytes(data.public_key_bytes)} · SIG ${formatBytes(data.signature_bytes)}</span>
        </div>
      </div>
      <div class="tamper-cards">
        ${cards
          .map(
            (card) => `
          <div class="tcard">
            <div class="tcard-top">
              <span>${card.num} · ${escapeHtml(card.title.toUpperCase())}</span>
              <span class="tcard-badge ${card.valid ? "valid" : "fail"}">${card.valid ? "VALID" : "GAGAL"}</span>
            </div>
            <div class="tcard-body">
              <div>${escapeHtml(card.detail)}</div>
              <div class="hash-box">${escapeHtml(card.extra).replace(/\n/g, "<br>")}</div>
              <div class="label">WAKTU VERIFY: ${escapeHtml(card.ms)} ms</div>
            </div>
          </div>
        `
          )
          .join("")}
      </div>
    `;
  }

  function renderMatrix(data) {
    state.lastMatrix = data;
    $("matrix-box").classList.remove("hidden");
    $("matrix-result").innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>ALGORITMA</th>
            <th>KELAS</th>
            <th>PUBKEY</th>
            <th>SIGNATURE</th>
            <th>ASLI</th>
            <th>UBAH 1 BYTE</th>
            <th>KUNCI SALAH</th>
            <th>WAKTU</th>
          </tr>
        </thead>
        <tbody>
          ${data.rows
            .map(
              (r) => `
            <tr>
              <td><strong>${escapeHtml(r.algorithm)}</strong></td>
              <td>${escapeHtml(r.family)}</td>
              <td>${formatBytes(r.public_key_bytes)}</td>
              <td>${formatBytes(r.signature_bytes)}</td>
              <td class="${r.original_valid ? "cell-valid" : "cell-fail"}">${r.original_valid ? "VALID" : "GAGAL"}</td>
              <td class="${r.tamper_1byte_valid ? "cell-valid" : "cell-fail"}">${r.tamper_1byte_valid ? "VALID" : "GAGAL"}</td>
              <td class="${r.wrong_key_valid ? "cell-valid" : "cell-fail"}">${r.wrong_key_valid ? "VALID" : "GAGAL"}</td>
              <td>${escapeHtml(r.total_ms)} ms</td>
            </tr>
          `
            )
            .join("")}
        </tbody>
      </table>
    `;
  }

  function renderIssuedCertificate(data) {
    const cert = data.certificate;
    const d = cert.certificate_data;
    const pretty = JSON.stringify(cert, null, 2);

    $("issue-result").innerHTML = `
      <div class="kv-grid">
        <div class="kv-item">
          <span class="kv-k">SERIAL</span>
          <span class="kv-v">${escapeHtml(d.serial_number)}</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">WAKTU TERBIT</span>
          <span class="kv-v">${escapeHtml(data.issue_ms)} ms</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">PUBKEY SUBJEK</span>
          <span class="kv-v">${formatBytes(data.subject_public_key_bytes)}</span>
        </div>
        <div class="kv-item">
          <span class="kv-k">SIG CA / JSON</span>
          <span class="kv-v">${formatBytes(data.issuer_signature_bytes)} / ${formatBytes(data.cert_size_bytes)}</span>
        </div>
      </div>
      <pre class="json-preview">${escapeHtml(pretty)}</pre>
      <div class="btn-row">
        <button type="button" class="btn btn-outline btn-sm" id="btn-dl-cert">UNDUH .JSON</button>
        <button type="button" class="btn btn-outline btn-sm" id="btn-send-cert-verify">VERIFIKASI SEKARANG</button>
        <button type="button" class="btn btn-primary btn-sm" id="btn-use-cert-sign">PAKAI TANDA TANGAN DOKUMEN</button>
      </div>
    `;

    $("btn-dl-cert").addEventListener("click", () => {
      const blob = new Blob([pretty], { type: "application/json" });
      downloadBlob(blob, `cert_${d.subject.nim}_${d.subject_algorithm}.json`);
    });

    $("btn-send-cert-verify").addEventListener("click", () => {
      $("cert-json-input").value = pretty;
      $("btn-verify-cert").click();
    });

    $("btn-use-cert-sign").addEventListener("click", () => {
      setSignMode("certificate");
      switchTab("dokumen");
    });
  }

  function renderCertVerifyResult(data) {
    const valid = Boolean(data.valid);
    const ch = data.checks || {};
    const checkItems = [
      { k: "STRUKTUR", ok: ch.structure },
      { k: "SHA-256", ok: ch.hash_match },
      { k: "CA", ok: ch.ca_trusted },
      { k: "SIG CA", ok: ch.signature_valid },
      { k: "BERLAKU", ok: ch.not_expired },
    ];

    $("cert-verify-result").innerHTML = `
      <div class="verdict ${valid ? "verdict-valid" : "verdict-fail"}">
        ${valid ? "" : '<div class="verdict-stripe"></div>'}
        <div class="verdict-body">
          <div class="verdict-head">
            <span class="verdict-status">${valid ? "[ VALID ]" : "[ GAGAL ]"}</span>
            <span class="verdict-time">${escapeHtml(data.verify_ms)} ms</span>
          </div>
          <p class="verdict-reason">${escapeHtml(data.reason)}</p>
        </div>
      </div>
      <div class="checks-grid">
        ${checkItems
          .map(
            (item) => `
          <div class="check-cell ${item.ok ? "ok" : ""}">
            <span>${item.k}</span>
            <strong>${item.ok ? "OK" : "GAGAL"}</strong>
          </div>
        `
          )
          .join("")}
      </div>
      ${
        data.subject
          ? `<div class="kv-grid">
               <div class="kv-item">
                 <span class="kv-k">SUBJEK</span>
                 <span class="kv-v">${escapeHtml(data.subject.nama)} (${escapeHtml(data.subject.nim)})</span>
               </div>
               <div class="kv-item">
                 <span class="kv-k">ALGORITMA</span>
                 <span class="kv-v">${escapeHtml(data.subject_algorithm)}</span>
               </div>
               <div class="kv-item full">
                 <span class="kv-k">SHA-256 TERHITUNG</span>
                 <span class="kv-v">${escapeHtml(data.computed_sha256 || "-")}</span>
               </div>
             </div>`
          : ""
      }
    `;
  }

  // EVENT BINDINGS
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll(".algo-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.algorithm = btn.dataset.algo;
      updateAlgoUI();
    });
  });

  document.querySelectorAll("[data-sign-mode]").forEach((btn) => {
    btn.addEventListener("click", () => setSignMode(btn.dataset.signMode));
  });

  document.querySelectorAll("[data-verify-mode]").forEach((btn) => {
    btn.addEventListener("click", () => setVerifyMode(btn.dataset.verifyMode));
  });

  bindDropzone("sign-dropzone", "sign-file", setSignFile);
  bindDropzone("verify-dropzone", "verify-file", setVerifyFile);
  bindDropzone("verify-sig-dropzone", "verify-sig-file", (file) => {
    setVerifySig(file, null, `${file.name} (${formatBytes(file.size)})`);
  });
  bindDropzone("tamper-dropzone", "tamper-file", setTamperFile);

  $("verify-pub-file").addEventListener("change", (e) => {
    const f = e.target.files[0];
    if (f) {
      state.verifyPubFile = f;
      $("verify-pub-label").textContent = `${f.name} (${formatBytes(f.size)})`;
    }
  });

  $("verify-cert-file").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    if (f) {
      state.verifyCertText = await f.text();
      $("verify-cert-label").textContent = `${f.name} (${formatBytes(f.size)})`;
    }
  });

  $("btn-use-issued-cert").addEventListener("click", () => {
    if (!state.issuedIdentity) return;
    state.verifyCertText = JSON.stringify(state.issuedIdentity.certificate);
    const s = state.issuedIdentity.certificate.certificate_data.subject;
    $("verify-cert-label").textContent = `Sertifikat: ${s.nama} (${s.nim})`;
  });

  $("btn-sample-sign").addEventListener("click", () => setSignFile(makeSampleFile()));
  $("btn-sample-tamper").addEventListener("click", () => setTamperFile(makeSampleFile()));

  $("btn-keygen").addEventListener("click", async () => {
    const btn = $("btn-keygen");
    setBusy(btn, true, "MEMBUAT...");
    showError("sign-error", "");
    try {
      const res = await fetch("/api/keygen", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ algorithm: state.algorithm }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Gagal membuat keypair.");
      await refreshStatus();
      $("key-status").textContent = `${data.algorithm} · ${formatBytes(data.public_key_bytes)} · FP ${data.public_key_fingerprint} · ${data.keygen_ms} ms`;
    } catch (err) {
      showError("sign-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("btn-download-pub").addEventListener("click", () => {
    window.location.href = `/api/public-key/${encodeURIComponent(state.algorithm)}`;
  });

  $("btn-sign").addEventListener("click", async () => {
    showError("sign-error", "");
    if (!state.signFile) {
      showError("sign-error", "Pilih berkas dokumen terlebih dahulu.");
      return;
    }
    if (state.signMode === "certificate" && !state.issuedIdentity) {
      showError("sign-error", "Terbitkan sertifikat dulu di tab 03 IDENTITAS.");
      return;
    }

    const btn = $("btn-sign");
    setBusy(btn, true, "MENANDATANGANI...");
    try {
      const fd = new FormData();
      fd.append("file", state.signFile);
      const alg =
        state.signMode === "certificate"
          ? state.issuedIdentity.certificate.certificate_data.subject_algorithm
          : state.algorithm;
      fd.append("algorithm", alg);
      if (state.signMode === "certificate") {
        fd.append("subject_private_key_b64", state.issuedIdentity.subject_private_key_b64);
      }

      const res = await fetch("/api/sign", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Penandatanganan gagal.");

      state.lastSigned = { ...data, file: state.signFile };
      if (!state.tamperFile) setTamperFile(state.signFile);
      renderSignResult(data);
      if (data.auto_generated_keypair) await refreshStatus();
    } catch (err) {
      showError("sign-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("btn-verify").addEventListener("click", async () => {
    showError("verify-error", "");
    if (!state.verifyFile) {
      showError("verify-error", "Pilih dokumen yang akan diverifikasi.");
      return;
    }
    if (!state.verifySigFile && !state.verifySigB64) {
      showError("verify-error", "Pilih file .sig atau kirim dari panel Tanda Tangan.");
      return;
    }

    const btn = $("btn-verify");
    setBusy(btn, true, "MEMVERIFIKASI...");
    try {
      const fd = new FormData();
      fd.append("file", state.verifyFile);
      fd.append("algorithm", state.algorithm);
      fd.append("mode", state.verifyMode);

      if (state.verifySigFile) {
        fd.append("signature_file", state.verifySigFile);
      } else {
        fd.append("signature_b64", state.verifySigB64);
      }

      if (state.verifyMode === "custom_key") {
        if (!state.verifyPubFile) throw new Error("Pilih file kunci publik (.pub).");
        fd.append("public_key_file", state.verifyPubFile);
      } else if (state.verifyMode === "certificate") {
        if (!state.verifyCertText) throw new Error("Pilih file sertifikat identitas (.json).");
        fd.append("certificate_json", state.verifyCertText);
      }

      const res = await fetch("/api/verify", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Verifikasi gagal diproses.");
      renderVerifyResult(data);
    } catch (err) {
      showError("verify-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("btn-run-tamper").addEventListener("click", async () => {
    showError("tamper-error", "");
    const file = state.tamperFile || (state.lastSigned && state.lastSigned.file);
    if (!file) {
      showError("tamper-error", "Pilih berkas uji atau klik Buat File Contoh.");
      return;
    }
    setTamperFile(file);

    const btn = $("btn-run-tamper");
    setBusy(btn, true, "MENGUJI...");
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("algorithm", state.algorithm);
      if (state.lastSigned && state.lastSigned.algorithm === state.algorithm && state.lastSigned.file === file) {
        fd.append("signature_b64", state.lastSigned.signature_b64);
      }
      const res = await fetch("/api/tamper", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Tamper test gagal.");
      renderTamperResult(data);
    } catch (err) {
      showError("tamper-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("btn-run-matrix").addEventListener("click", async () => {
    showError("tamper-error", "");
    const file = state.tamperFile || (state.lastSigned && state.lastSigned.file);
    if (!file) {
      showError("tamper-error", "Pilih berkas uji atau klik Buat File Contoh.");
      return;
    }
    setTamperFile(file);

    const btn = $("btn-run-matrix");
    setBusy(btn, true, "MENGUJI 4 ALGO...");
    try {
      const fd = new FormData();
      fd.append("file", file);
      const res = await fetch("/api/tamper-matrix", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Matriks tamper gagal.");
      renderMatrix(data);
    } catch (err) {
      showError("tamper-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("btn-copy-matrix").addEventListener("click", async () => {
    if (!state.lastMatrix) return;
    const header = "| Algoritma | Kelas | Public Key (B) | Signature (B) | Dokumen Asli | Ubah 1 Byte | Kunci Salah |\n|---|---|---:|---:|---|---|---|";
    const body = state.lastMatrix.rows
      .map(
        (r) =>
          `| ${r.algorithm} | ${r.family} | ${r.public_key_bytes} | ${r.signature_bytes} | ${r.original_valid ? "VALID" : "GAGAL"} | ${r.tamper_1byte_valid ? "VALID" : "GAGAL"} | ${r.wrong_key_valid ? "VALID" : "GAGAL"} |`
      )
      .join("\n");
    try {
      await navigator.clipboard.writeText(`${header}\n${body}`);
      const btn = $("btn-copy-matrix");
      const old = btn.textContent;
      btn.textContent = "TERSALIN";
      setTimeout(() => {
        btn.textContent = old;
      }, 1500);
    } catch (_) {
      showError("tamper-error", "Clipboard tidak tersedia di browser ini.");
    }
  });

  $("btn-issue-cert").addEventListener("click", async () => {
    showError("issue-error", "");
    const nama = $("id-nama").value.trim();
    const nim = $("id-nim").value.trim();
    const algorithm = $("id-algo").value;
    if (!nama || !nim) {
      showError("issue-error", "Nama dan NIM wajib diisi.");
      return;
    }

    const btn = $("btn-issue-cert");
    setBusy(btn, true, "MENERBITKAN...");
    try {
      const res = await fetch("/api/identity/issue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nama, nim, algorithm }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Gagal menerbitkan sertifikat.");
      state.issuedIdentity = data;
      $("btn-use-issued-cert").classList.remove("hidden");
      updateSignCertBanner();
      renderIssuedCertificate(data);
    } catch (err) {
      showError("issue-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("cert-upload-input").addEventListener("change", async (e) => {
    const f = e.target.files[0];
    if (f) {
      $("cert-json-input").value = await f.text();
    }
  });

  $("btn-verify-cert").addEventListener("click", async () => {
    showError("cert-verify-error", "");
    const raw = $("cert-json-input").value.trim();
    if (!raw) {
      showError("cert-verify-error", "Tempel atau unggah sertifikat JSON terlebih dahulu.");
      return;
    }

    const btn = $("btn-verify-cert");
    setBusy(btn, true, "MEMVERIFIKASI...");
    try {
      const res = await fetch("/api/identity/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ certificate: raw }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Gagal memverifikasi sertifikat.");
      renderCertVerifyResult(data);
    } catch (err) {
      showError("cert-verify-error", err.message);
    } finally {
      setBusy(btn, false);
    }
  });

  $("btn-tamper-cert").addEventListener("click", () => {
    showError("cert-verify-error", "");
    const raw = $("cert-json-input").value.trim();
    if (!raw) {
      showError("cert-verify-error", "Masukkan sertifikat JSON dulu sebelum simulasi tamper.");
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      const curName = parsed?.certificate_data?.subject?.nama;
      if (!curName) throw new Error("Field subject.nama tidak ditemukan.");
      const lastChar = curName.slice(-1);
      const nextChar = lastChar === "X" ? "Y" : "X";
      parsed.certificate_data.subject.nama = curName.slice(0, -1) + nextChar;
      $("cert-json-input").value = JSON.stringify(parsed, null, 2);
      $("btn-verify-cert").click();
    } catch (err) {
      showError("cert-verify-error", err.message);
    }
  });

  // INIT
  refreshStatus();
})();
