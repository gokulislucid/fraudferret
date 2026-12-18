(() => {
  const BANNER_ID = "ff-banner";
  const VERDICT_LABEL = {
    safe: "no crypto fraud indicators",
    suspicious: "suspicious — verify before acting",
    high_risk: "high risk — likely crypto fraud",
    critical: "CRITICAL — do not interact",
  };

  let lastKey = "";
  let timer = null;

  const textOf = (el) => (el ? (el.innerText || "").trim() : "");

  function extractEmail() {
    const subject = textOf(document.querySelector("h2.hP"));

    const fromEls = document.querySelectorAll("span.gD");
    const fromEl = fromEls.length ? fromEls[fromEls.length - 1] : null;
    let senderEmail = "";
    if (fromEl) {
      senderEmail =
        fromEl.getAttribute("email") ||
        fromEl.getAttribute("data-hovercard-id") ||
        "";
    }
    if (!senderEmail) {
      const go = document.querySelector("span.go");
      senderEmail = go ? textOf(go).replace(/[<>]/g, "") : "";
    }
    const senderName = fromEl
      ? fromEl.getAttribute("name") || textOf(fromEl)
      : "";

    const bodies = document.querySelectorAll("div.a3s");
    const bodyEl = bodies.length ? bodies[bodies.length - 1] : null;

    return {
      subject,
      sender_name: senderName,
      sender_email: senderEmail,
      body: textOf(bodyEl),
      html: bodyEl ? bodyEl.innerHTML : "",
    };
  }

  function keyFor(email) {
    return [email.subject, email.sender_email, (email.body || "").slice(0, 300)].join("|");
  }

  function removeBanner() {
    const old = document.getElementById(BANNER_ID);
    if (old) old.remove();
  }

  function renderBanner(result) {
    removeBanner();
    if (!result) return;
    if (result.verdict === "safe") {
      toast();
      return;
    }

    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.className = `ff-banner ff-${result.verdict}`;

    const header = document.createElement("div");
    header.className = "ff-header";

    const title = document.createElement("strong");
    title.textContent = `🛡 FraudFerret — ${VERDICT_LABEL[result.verdict] || result.verdict}`;

    const score = document.createElement("span");
    score.className = "ff-score";
    score.textContent = `risk ${result.risk_score}/100`;

    const close = document.createElement("button");
    close.className = "ff-close";
    close.title = "Dismiss";
    close.textContent = "×";
    close.addEventListener("click", removeBanner);

    header.append(title, score, close);
    banner.appendChild(header);

    const list = document.createElement("ul");
    list.className = "ff-findings";
    (result.findings || []).slice(0, 6).forEach((f) => {
      const li = document.createElement("li");
      const sev = document.createElement("span");
      sev.className = `ff-sev ff-sev-${f.severity}`;
      sev.textContent = f.severity;
      const txt = document.createElement("span");
      txt.textContent = ` ${f.title} — ${f.detail}`;
      li.append(sev, txt);
      list.appendChild(li);
    });
    banner.appendChild(list);

    const anchor =
      document.querySelector("div.adn") || document.querySelector('[role="main"]');
    if (anchor) {
      anchor.prepend(banner);
    }
  }

  function toast() {
    const el = document.createElement("div");
    el.id = BANNER_ID;
    el.className = "ff-toast";
    el.textContent = "✓ FraudFerret: no fraud indicators";
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function scan() {
    const email = extractEmail();
    if (!email.body || email.body.length < 10) return;
    const key = keyFor(email);
    if (key === lastKey) return;
    lastKey = key;

    chrome.runtime.sendMessage({ type: "ff-scan", email }, (resp) => {
      if (chrome.runtime.lastError) {
        console.warn("[FF] scan failed:", chrome.runtime.lastError.message);
        return;
      }
      if (!resp || !resp.ok) {
        console.warn("[FF] scan failed:", resp && resp.error);
        return;
      }
      renderBanner(resp.result);
    });
  }

  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(scan, 800);
  }

  const observer = new MutationObserver(schedule);
  observer.observe(document.body, { childList: true, subtree: true });
  window.addEventListener("hashchange", schedule);
  schedule();
})();
