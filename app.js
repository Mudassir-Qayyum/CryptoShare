const views = {
  home: document.querySelector("#home-view"),
  auth: document.querySelector("#auth-view"),
  dashboard: document.querySelector("#dashboard-view"),
};
const publicNav = document.querySelector("#public-nav");
const accountNav = document.querySelector("#account-nav");
const toast = document.querySelector("#toast");
const fileInput = document.querySelector("#file-input");
let currentUser = null;
let activeTab = "owned";
let toastTimer;

document.querySelector("#year").textContent = new Date().getFullYear();

function csrfCookie() {
  const entry = document.cookie.split("; ").find((cookie) => cookie.startsWith("cryptoshare_csrf="));
  return entry ? decodeURIComponent(entry.slice("cryptoshare_csrf=".length)) : "";
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const method = (options.method || "GET").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    headers.set("X-CSRF-Token", csrfCookie());
  }
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  if (response.status === 204) return null;
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    const message = payload?.detail || `The request failed (${response.status}).`;
    throw new Error(Array.isArray(message) ? message.map((entry) => entry.msg).join(" ") : message);
  }
  return payload;
}

function showToast(message, isError = false) {
  toast.textContent = message;
  toast.classList.toggle("error", isError);
  toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add("hidden"), 4200);
}

function showView(name) {
  Object.entries(views).forEach(([key, element]) => element.classList.toggle("hidden", key !== name));
  publicNav.classList.toggle("hidden", name === "dashboard");
  accountNav.classList.toggle("hidden", name !== "dashboard");
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setAuthMode(mode) {
  const registering = mode === "register";
  document.querySelector("#register-form").classList.toggle("hidden", !registering);
  document.querySelector("#login-form").classList.toggle("hidden", registering);
  document.querySelector("#form-title").textContent = registering ? "Create your account" : "Welcome back";
  document.querySelector("#form-subtitle").textContent = registering
    ? "A secure space for the files that matter."
    : "Sign in to your private file workspace.";
  const heading = document.querySelector("#auth-heading");
  heading.replaceChildren(
    document.createTextNode(registering ? "Your private" : "Good to have"),
    document.createElement("br"),
    document.createTextNode(registering ? "workspace awaits." : "you back."),
  );
  document.querySelector("#auth-switch").replaceChildren(
    document.createTextNode(registering ? "Already have an account? " : "New to CryptoShare? "),
    makeButton(registering ? "login" : "register", registering ? "Log in" : "Create an account"),
  );
  showView("auth");
}

function makeButton(view, label) {
  const button = document.createElement("button");
  button.type = "button";
  button.dataset.view = view;
  button.textContent = label;
  return button;
}

function setCurrentUser(user) {
  currentUser = user;
  document.querySelector("#welcome-name").textContent = user.username;
  document.querySelector("#nav-username").textContent = user.username;
  document.querySelector("#account-email").textContent = user.email;
}

function bytesLabel(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function createFileRow(file) {
  const row = document.createElement("article");
  row.className = "file-row";
  const info = document.createElement("div");
  info.className = "file-info";
  const icon = document.createElement("span");
  icon.className = "file-icon";
  icon.textContent = "▤";
  icon.setAttribute("aria-hidden", "true");
  const details = document.createElement("div");
  const name = document.createElement("b");
  name.textContent = file.filename;
  const meta = document.createElement("small");
  const date = new Date(file.created_at);
  meta.textContent = `${bytesLabel(file.size)} · ${file.is_owner ? "Your file" : `From ${file.owner_username}`} · ${date.toLocaleDateString()}`;
  details.append(name, meta);
  info.append(icon, details);

  const actions = document.createElement("div");
  actions.className = "file-actions";
  const download = actionButton("Download", "download-file");
  download.dataset.fileId = file.id;
  actions.append(download);
  if (file.is_owner) {
    const share = actionButton("Manage access", "toggle-share");
    share.dataset.fileId = file.id;
    actions.append(share);
    const remove = actionButton("Delete", "delete-file", true);
    remove.dataset.fileId = file.id;
    actions.append(remove);
  }
  row.append(info, actions);
  if (file.is_owner) row.append(createShareTools(file.id));
  return row;
}

function actionButton(label, action, danger = false) {
  const button = document.createElement("button");
  button.className = `text-button${danger ? " danger" : ""}`;
  button.dataset.action = action;
  button.textContent = label;
  return button;
}

function createShareTools(fileId) {
  const tools = document.createElement("div");
  tools.className = "share-tools hidden";
  tools.dataset.shareTools = fileId;
  const form = document.createElement("form");
  form.className = "share-form";
  form.dataset.fileId = fileId;
  const input = document.createElement("input");
  input.type = "email";
  input.name = "email";
  input.maxLength = 254;
  input.required = true;
  input.placeholder = "Recipient’s registered email";
  input.setAttribute("aria-label", "Recipient’s registered email");
  const submit = document.createElement("button");
  submit.className = "text-button";
  submit.type = "submit";
  submit.textContent = "Share file";
  form.append(input, submit);
  const recipients = document.createElement("div");
  recipients.className = "share-list";
  recipients.dataset.recipients = fileId;
  tools.append(form, recipients);
  return tools;
}

async function loadShares(fileId) {
  const list = document.querySelector(`[data-recipients="${CSS.escape(fileId)}"]`);
  if (!list) return;
  list.replaceChildren();
  try {
    const recipients = await request(`/api/files/${encodeURIComponent(fileId)}/shares`);
    if (!recipients.length) {
      const empty = document.createElement("small");
      empty.className = "share-empty";
      empty.textContent = "No one else has access yet.";
      list.append(empty);
      return;
    }
    for (const recipient of recipients) {
      const chip = document.createElement("span");
      chip.className = "share-chip";
      const label = document.createElement("span");
      label.textContent = `${recipient.username} · ${recipient.email}`;
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.textContent = "×";
      revoke.title = `Revoke access for ${recipient.username}`;
      revoke.setAttribute("aria-label", revoke.title);
      revoke.addEventListener("click", async () => {
        try {
          await request(`/api/files/${encodeURIComponent(fileId)}/shares/${recipient.id}`, { method: "DELETE" });
          showToast(`Access revoked for ${recipient.username}.`);
          await loadShares(fileId);
        } catch (error) {
          showToast(error.message, true);
        }
      });
      chip.append(label, revoke);
      list.append(chip);
    }
  } catch (error) {
    showToast(error.message, true);
  }
}

async function loadFiles() {
  const target = document.querySelector("#file-list");
  target.replaceChildren();
  target.classList.add("loading");
  try {
    const [owned, shared] = await Promise.all([request("/api/files"), request("/api/shared")]);
    document.querySelector("#owned-count").textContent = owned.length;
    document.querySelector("#shared-count").textContent = shared.length;
    const files = activeTab === "owned" ? owned : shared;
    document.querySelector("#empty-files").classList.toggle("hidden", files.length > 0);
    files.forEach((file) => target.append(createFileRow(file)));
    if (activeTab === "owned") {
      for (const file of owned) await loadShares(file.id);
    }
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    target.classList.remove("loading");
  }
}

function showNotice(message, isError = false) {
  const notice = document.querySelector("#notice");
  notice.textContent = message;
  notice.classList.toggle("error", isError);
  notice.classList.remove("hidden");
}

function clearNotice() {
  document.querySelector("#notice").classList.add("hidden");
}

async function openDashboard(user) {
  setCurrentUser(user);
  activeTab = "owned";
  document.querySelectorAll(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === activeTab));
  showView("dashboard");
  clearNotice();
  await loadFiles();
}

document.addEventListener("click", async (event) => {
  const viewButton = event.target.closest("[data-view]");
  if (viewButton) {
    if (viewButton.dataset.view === "home") showView("home");
    else setAuthMode(viewButton.dataset.view);
    return;
  }
  const tab = event.target.closest("[data-tab]");
  if (tab) {
    activeTab = tab.dataset.tab;
    document.querySelectorAll(".tab").forEach((item) => item.classList.toggle("active", item === tab));
    clearNotice();
    await loadFiles();
    return;
  }
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const fileId = button.dataset.fileId;
  try {
    if (button.dataset.action === "download-file") {
      button.disabled = true;
      const response = await fetch(`/api/files/${encodeURIComponent(fileId)}/download`, { credentials: "same-origin" });
      if (!response.ok) {
        const errorBody = await response.json().catch(() => ({}));
        throw new Error(errorBody.detail || `Download failed (${response.status}).`);
      }
      const objectUrl = URL.createObjectURL(await response.blob());
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = fileNameFromDisposition(response.headers.get("content-disposition")) || "download";
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(objectUrl);
    } else if (button.dataset.action === "toggle-share") {
      const tools = document.querySelector(`[data-share-tools="${CSS.escape(fileId)}"]`);
      tools.classList.toggle("hidden");
      if (!tools.classList.contains("hidden")) await loadShares(fileId);
    } else if (button.dataset.action === "delete-file") {
      if (!window.confirm("Delete this file and revoke all shares? This cannot be undone.")) return;
      await request(`/api/files/${encodeURIComponent(fileId)}`, { method: "DELETE" });
      showToast("File deleted.");
      await loadFiles();
    }
  } catch (error) {
    showToast(error.message, true);
  } finally {
    button.disabled = false;
  }
});

function fileNameFromDisposition(value) {
  const match = value?.match(/filename\*=UTF-8''([^;]+)/i);
  if (!match) return "";
  try { return decodeURIComponent(match[1]); } catch { return ""; }
}

document.querySelector("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  if (data.get("password") !== data.get("confirm_password")) {
    showToast("Passwords do not match.", true);
    return;
  }
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const user = await request("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: data.get("username"), email: data.get("email"), password: data.get("password") }),
    });
    form.reset();
    await openDashboard(user);
    showToast("Your secure account is ready.");
  } catch (error) {
    showToast(error.message, true);
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const data = new FormData(form);
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    const user = await request("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: data.get("email"), password: data.get("password") }),
    });
    form.reset();
    await openDashboard(user);
    showToast("You’re signed in.");
  } catch (error) {
    showToast(error.message, true);
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#logout-button").addEventListener("click", async () => {
  try {
    await request("/api/auth/logout", { method: "POST" });
    currentUser = null;
    await request("/api/csrf");
    showView("home");
    showToast("You’ve been signed out.");
  } catch (error) {
    showToast(error.message, true);
  }
});

document.querySelector("#upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = fileInput.files[0];
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) {
    showToast("Files must be 25 MB or smaller.", true);
    return;
  }
  const button = document.querySelector("#upload-button");
  button.disabled = true;
  button.querySelector(".button-label").textContent = "Encrypting and uploading…";
  document.querySelector("#upload-progress").classList.remove("hidden");
  clearNotice();
  try {
    await request("/api/files", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-File-Name": encodeURIComponent(file.name) },
      body: file,
    });
    document.querySelector("#upload-form").reset();
    document.querySelector("#selected-file").classList.add("hidden");
    showToast("File encrypted and uploaded successfully.");
    activeTab = "owned";
    document.querySelectorAll(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === activeTab));
    await loadFiles();
  } catch (error) {
    showToast(error.message, true);
  } finally {
    button.disabled = false;
    button.querySelector(".button-label").textContent = "Encrypt & upload";
    document.querySelector("#upload-progress").classList.add("hidden");
  }
});

document.querySelector("#file-list").addEventListener("submit", async (event) => {
  const form = event.target.closest(".share-form");
  if (!form) return;
  event.preventDefault();
  const input = form.elements.email;
  const submit = form.querySelector("button");
  submit.disabled = true;
  try {
    await request(`/api/files/${encodeURIComponent(form.dataset.fileId)}/shares`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: input.value }),
    });
    input.value = "";
    showToast("File shared securely.");
    await loadShares(form.dataset.fileId);
  } catch (error) {
    showToast(error.message, true);
  } finally {
    submit.disabled = false;
  }
});

fileInput.addEventListener("change", () => {
  const file = fileInput.files[0];
  const selected = document.querySelector("#selected-file");
  if (!file) return selected.classList.add("hidden");
  selected.textContent = `${file.name} · ${bytesLabel(file.size)}`;
  selected.classList.remove("hidden");
});

const dropZone = document.querySelector("#drop-zone");
dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  dropZone.classList.add("dragging");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropZone.classList.remove("dragging");
  if (event.dataTransfer.files.length) {
    fileInput.files = event.dataTransfer.files;
    fileInput.dispatchEvent(new Event("change"));
  }
});

async function initialize() {
  try {
    await request("/api/csrf");
    const user = await request("/api/auth/me");
    await openDashboard(user);
  } catch (error) {
    if (!error.message.includes("sign in")) showToast(error.message, true);
    showView("home");
  }
}

initialize();
