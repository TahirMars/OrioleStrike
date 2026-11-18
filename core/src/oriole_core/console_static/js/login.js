document.getElementById("themeToggle").onclick = () => window.toggleTheme();

const err = document.getElementById("err");
document.getElementById("f").onsubmit = async (e) => {
  e.preventDefault();
  err.textContent = "";
  try {
    const signal = AbortSignal.timeout(15000);
    const r = await fetch("/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.getElementById("user").value,
        password: document.getElementById("pass").value,
      }),
      signal,
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || "登录失败");
    localStorage.setItem("oriole_admin_token", j.access_token);
    location.href = "/console/";
  } catch (ex) {
    if (ex instanceof DOMException && ex.name === "TimeoutError") {
      err.textContent = "登录超时，请重试";
      return;
    }
    err.textContent = ex.message || String(ex);
  }
};
