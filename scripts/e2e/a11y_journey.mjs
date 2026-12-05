// Browser acceptance for the Management Console and Workbench.
import path from "node:path";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function recordAxe(page, axeSource, row, phase) {
  await page.evaluate(axeSource);
  const { violations, incomplete } = await page.evaluate(async () => {
    const r = await window.axe.run(document, {
      runOnly: {
        type: "tag",
        values: [
          "wcag2a",
          "wcag2aa",
          "wcag21a",
          "wcag21aa",
          "wcag22aa",
          "best-practice",
        ],
      },
    });
    return {
      violations: r.violations.map((v) => ({
        id: v.id,
        impact: v.impact,
        nodes: v.nodes.length,
        sample: v.nodes[0]?.target.join(" "),
      })),
      incomplete: r.incomplete.map((rule) => ({
        id: rule.id,
        nodes: rule.nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
      })),
    };
  });
  row.violations.push(...violations);
  row.axeScans.push({ phase, incomplete });
}

async function runSteps(page, steps = []) {
  for (const s of steps) {
    if (s.clickRole)
      await page
        .getByRole(s.clickRole.role, { name: s.clickRole.name, exact: true })
        .click();
    if (s.click) await page.locator(s.click).click();
    if (s.fill) await page.locator(s.fill.selector).fill(s.fill.value);
    if (s.submit) await page.locator(s.submit).click();
    if (s.wait) await sleep(s.wait);
  }
}

async function keyboard(page, presses) {
  const seq = [];
  await page.evaluate(() => document.activeElement?.blur());
  for (let i = 0; i < presses; i++) {
    await page.keyboard.press("Tab");
    seq.push(
      await page.evaluate(() => {
        const el = document.activeElement;
        if (!el || el === document.body) return null;
        const cs = getComputedStyle(el);
        const visible =
          (cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) > 0) ||
          cs.boxShadow !== "none";
        const name = (
          el.getAttribute("aria-label") ||
          el.textContent ||
          el.getAttribute("name") ||
          ""
        )
          .trim()
          .slice(0, 40);
        return {
          tag: el.tagName.toLowerCase(),
          role: el.getAttribute("role"),
          name,
          focusVisible: visible,
        };
      }),
    );
  }
  return seq.filter(Boolean);
}

const APP_THREADS = "/_mw/api/v1/threads";

function check(condition, message) {
  if (!condition) throw new Error(message);
}

async function expectFocus(locator, message) {
  await locator.waitFor({ state: "visible" });
  check(
    await locator.evaluate(async (el) => {
      const deadline = performance.now() + 1500;
      while (document.activeElement !== el && performance.now() < deadline)
        await new Promise(requestAnimationFrame);
      return document.activeElement === el;
    }),
    message,
  );
}

async function openTab(page, name) {
  const tab = page.getByRole("tab", { name, exact: true });
  await tab.click();
  return page.locator(`#${await tab.getAttribute("aria-controls")}`);
}

async function waitForSettlement(page, requestId) {
  // Stopping the view leaves the provider owner running. Keep the next case
  // behind this hold so the accessibility matrix does not consume app slots.
  const url = new URL(`/_mw/api/v1/requests/${encodeURIComponent(requestId)}`, page.url());
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const response = await page.request.get(url.href, { timeout: 2_000 });
    if (!response.ok()) throw new Error(`Fixture request status returned HTTP ${response.status()}`);
    const { billing } = await response.json();
    if (["settled", "unresolved", "released_no_charge"].includes(billing?.state)) return;
    await sleep(150);
  }
  throw new Error("Fixture billing stayed open for 15 seconds");
}

async function streamFocus(page, target, mode, requestId) {
  const panel = page.locator("[role=tabpanel]:not([hidden])");
  const { stopLabel = "Stop", submitLabel = "Generate", natural } = target;
  const stop = panel.getByRole("button", { name: stopLabel, exact: true });
  const submit = panel.getByRole("button", { name: submitLabel, exact: true });
  await stop.waitFor({ state: "visible" });
  if (mode === "reduced-motion") {
    const pulse = panel.locator(".pulse");
    await pulse.waitFor({ state: "visible" });
    check(
      (await pulse.evaluate((el) => getComputedStyle(el).animationName)) ===
        "none",
      "The stream pulse animates in reduced motion mode",
    );
  }
  await stop.focus();
  await stop.press("Enter");
  await stop.waitFor({ state: "hidden" });
  await expectFocus(submit, `${stopLabel} did not return focus to ${submitLabel}`);
  const proof = { stopFocus: true };
  try {
    await waitForSettlement(page, requestId);
  } catch (error) {
    throw new Error(`Stopped fixture stream did not settle: ${error.message}`);
  }

  if (natural) {
    await panel
      .locator("textarea[name=prompt]")
      .fill(`[[slow]] ${"a word ".repeat(7)}`);
    await submit.click();
    await stop.focus();
    await stop.waitFor({ state: "hidden" });
    await expectFocus(submit, "Natural completion lost the focused Stop control");
    proof.naturalFocus = true;

    const prompt = panel.locator("textarea[name=prompt]");
    await submit.click();
    await stop.waitFor({ state: "visible" });
    await prompt.focus();
    await stop.waitFor({ state: "hidden" });
    await expectFocus(prompt, "Natural completion stole focus from the prompt");
    proof.keptPromptFocus = true;
  }
  return proof;
}

async function retryThreads(page, context) {
  const url = (u) => u.pathname === APP_THREADS;
  let refused = false;
  await context.route(url, async (route) => {
    if (refused || route.request().method() !== "GET") return route.continue();
    refused = true;
    await route.fulfill({
      status: 503,
      json: {
        error: {
          code: "unavailable",
          message: "Synthetic temporary threads failure.",
        },
      },
    });
  });
  return async () => {
    const panel = await openTab(page, "Threads");
    const retry = panel.getByRole("button", { name: "Try again", exact: true });
    const response = page.waitForResponse(
      (r) =>
        url(new URL(r.url())) && r.request().method() === "GET" && r.ok(),
    );
    await retry.click();
    await response;
    check(refused, "The synthetic 503 was not exercised");
    await expectFocus(
      panel.getByRole("heading", { name: "Conversation threads" }),
      "Retry did not focus the conversation threads heading",
    );
    return { recoveredThreads: true };
  };
}

async function appToggle(page, context, appId) {
  const endpoint = (u) => u.pathname === `/api/v1/admin/apps/${appId}`;
  let continueRequest;
  let writes = 0;
  const held = new Promise((resolve) => {
    continueRequest = resolve;
  });
  await context.route(endpoint, async (route) => {
    if (route.request().method() === "PATCH") {
      writes++;
      await held;
    }
    await route.continue();
  });
  return async () => {
    const enable = page.getByRole("button", {
      name: "Enable threads",
      exact: true,
    });
    const disable = page.getByRole("button", {
      name: "Disable threads",
      exact: true,
    });
    try {
      await enable.click();
      check(
        (await enable.getAttribute("aria-disabled")) === "true",
        "Pending Enable threads does not expose its disabled state",
      );
      await expectFocus(enable, "Pending Enable threads lost focus");
      await page.keyboard.press("Enter");
      continueRequest();
      await disable.waitFor({ state: "visible" });
      await expectFocus(disable, "Enable threads lost focus after the toggle");
      check(writes === 1, "The busy toggle was dispatched more than once");
      return { pendingFocus: true, replacementFocus: true, toggleWrites: writes };
    } finally {
      continueRequest();
    }
  };
}

async function eraseThread(page) {
  await page.getByRole("button", { name: "Delete my stored threads" }).click();
  await page.getByRole("button", { name: "Delete all stored threads" }).click();
  const heading = page.getByRole("heading", { name: "Nothing granted yet", exact: true });
  await heading.waitFor();
  const status = page.getByText("Deleted 1 stored thread.", { exact: true });
  await expectFocus(
    status,
    "Deleting the last thread did not preserve and focus its success message",
  );
  return { noAccessEraseFocus: true, heading: await heading.innerText(), status: await status.innerText() };
}

async function duplicateGroup(page, groupId) {
  const form = page.locator("form").filter({
    has: page.getByRole("button", { name: "Create group", exact: true }),
  });
  const id = form.getByLabel("Group ID");
  await id.fill(groupId);
  await form.getByLabel("Display name").fill("Synthetic duplicate group");
  await form.getByRole("button", { name: "Create group", exact: true }).click();
  await page.waitForFunction((label) =>
    Array.from(document.querySelectorAll("label")).some(
      (el) => el.textContent.includes(label) && el.querySelector("[aria-invalid=true]"),
    ), "Group ID");
  const feedback = await id.evaluate((el) => {
    const message = (el.getAttribute("aria-describedby") ?? "")
      .split(/\s+/)
      .map((key) => document.getElementById(key)?.textContent ?? "")
      .join(" ");
    return {
      invalid: el.getAttribute("aria-invalid"),
      focused: document.activeElement === el,
      hasMessage: message.includes("already exists") && message.includes("Choose another ID"),
    };
  });
  check(feedback.invalid === "true", "Duplicate group ID was not marked invalid");
  check(feedback.hasMessage, "Duplicate group ID did not describe its error and fix");
  check(feedback.focused, "Duplicate group ID did not receive focus");
  return { fieldErrorFocus: true };
}

async function tabFocus(page, mode) {
  const tabs = page.getByRole("tablist").getByRole("tab");
  const first = tabs.first();
  const last = tabs.last();
  await first.focus();
  await page.keyboard.press("End");
  await expectFocus(last, "End did not reach the last Workbench tab");
  check(
    (await last.getAttribute("aria-selected")) === "true",
    "The focused Workbench tab was not selected",
  );
  if (mode === "forced-colors") {
    await page.locator("main").focus();
    check(
      (await last.evaluate((el) => getComputedStyle(el).outlineStyle)) !== "none",
      "The selected tab has no forced-colors outline",
    );
    await last.focus();
  }
  await page.keyboard.press("Home");
  await expectFocus(first, "Home did not return to the first Workbench tab");
  return { tabFocus: true };
}

function configurations(task, target) {
  const standard = task.widths.flatMap((width) =>
    task.schemes.map((scheme) => ({ width, scheme, mode: "normal" })),
  );
  if (target.desktopOnly)
    return [{ width: task.widths.at(-1), scheme: "light", mode: "normal" }];
  const alternate = target.media
    ? [task.widths[0], task.widths.at(-1)].flatMap((width) =>
        ["forced-colors", "reduced-motion"].map((mode) => ({
          width,
          scheme: "light",
          mode,
        })),
      )
    : [];
  return [...standard, ...alternate];
}

async function pageState(page) {
  return page.evaluate(() => {
    const main = document.querySelector("main");
    const styles = getComputedStyle(main ?? document.documentElement);
    const colors = document.createElement("canvas").getContext("2d", {
      willReadFrequently: true,
    });
    const luminance = (value) => {
      colors.fillStyle = value;
      colors.fillRect(0, 0, 1, 1);
      const [r, g, b] = colors.getImageData(0, 0, 1, 1).data;
      const linear = (byte) => {
        const n = byte / 255;
        return n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
    };
    const input = styles.getPropertyValue("--input").trim();
    const muted = styles.getPropertyValue("--muted").trim();
    const [low, high] = [luminance(input), luminance(muted)].sort((a, b) => a - b);
    return {
      h1: main?.querySelector("h1")?.textContent.trim() ?? null,
      title: document.title,
      notice:
        main
          ?.querySelector(".notice, [role=alert], [role=status]")
          ?.textContent.trim()
          .slice(0, 160) ?? null,
      mainText: main?.innerText.trim().slice(0, 120) ?? null,
      borderContrast: input && muted ? (high + 0.05) / (low + 0.05) : null,
      forcedColors: matchMedia("(forced-colors: active)").matches,
      reducedMotion: matchMedia("(prefers-reduced-motion: reduce)").matches,
      flags: [
        ["csrf_failed", /csrf_failed/],
        ["no corpus offered", /No corpus is granted/],
        ["no SQL operation offered", /No SQL operations are granted/],
      ]
        .filter(([, re]) => re.test(document.body.innerText))
        .map(([n]) => n),
    };
  });
}

export async function a11yJourney(browser, task, axeSource, shots) {
  const results = [];
  for (const target of task.targets) {
    for (const { width, scheme, mode } of configurations(task, target)) {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        colorScheme: scheme,
        forcedColors: mode === "forced-colors" ? "active" : "none",
        reducedMotion: mode === "reduced-motion" ? "reduce" : "no-preference",
      });
      const page = await context.newPage();
      page.setDefaultTimeout(8_000);
      const pageErrors = [];
      page.on("pageerror", (e) => pageErrors.push(String(e.message).slice(0, 200)));
      page.on("console", (m) => {
        if (m.type() === "error" && /Content Security Policy/.test(m.text()))
          pageErrors.push(`CSP: ${m.text().slice(0, 200)}`);
      });
      const r = { target: target.name, width, scheme, mode, pageErrors, violations: [], axeScans: [] };
      let stage = "page setup";
      try {
        if (target.cookies?.length) await context.addCookies(target.cookies);
        const focusJourney =
          target.interaction === "retry"
            ? await retryThreads(page, context)
            : target.interaction === "app-toggle"
              ? await appToggle(page, context, target.appId)
              : null;
        await page.goto(target.url, { waitUntil: "load" });
        await page.locator("main h1").first().waitFor();
        if (target.name.startsWith("workbench-")) {
          const heading = target.name === "workbench-empty" ? "Nothing granted yet" : "Workbench";
          await page.getByRole("heading", { name: heading, exact: true }).waitFor();
          if (target.name !== "workbench-empty")
            await page.waitForFunction(() => document.title.endsWith(" · Kurokeep"));
        } else {
          await page.waitForLoadState("networkidle");
        }
        await runSteps(page, target.steps);
        let requestId;
        if (target.interaction === "stream") {
          stage = "fixture stream startup";
          const panel = page.locator("[role=tabpanel]:not([hidden])");
          await panel.getByRole("button", {
            name: target.stopLabel ?? "Stop",
            exact: true,
          }).waitFor({ state: "visible" });
          await panel.locator(".stream-status.is-streaming").waitFor({ state: "visible" });
          requestId = await panel.locator(".stream dl.facts-inline > div")
            .filter({ has: page.getByText("Request", { exact: true }) })
            .locator("code").textContent();
          check(requestId, "Fixture stream did not render a request ID");
        }
        stage = "baseline DOM and axe";
        r.state = await pageState(page);
        r.overflowPx = await page.evaluate(
          () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
        );
        await recordAxe(page, axeSource, r, stage);
        if (target.keyboard && (width === task.widths.at(-1) || mode !== "normal"))
          r.keyboard = await keyboard(page, target.keyboard);
        if (focusJourney) r.interaction = await focusJourney();
        if (target.interaction === "stream") {
          stage = "live Stop and stream focus";
          r.interaction = await streamFocus(
            page,
            {
              stopLabel: target.stopLabel,
              submitLabel: target.submitLabel,
              natural: target.natural && width === task.widths.at(-1) && scheme === "light" && mode === "normal",
            },
            mode,
            requestId,
          );
          stage = "post-Stop axe";
          await recordAxe(page, axeSource, r, stage);
        }
        if (target.interaction === "tabs")
          r.interaction = await tabFocus(page, mode);
        if (target.interaction === "erase") {
          stage = "thread erasure and empty-state focus";
          r.interaction = await eraseThread(page);
        }
        if (target.interaction === "group-error") {
          stage = "duplicate group feedback";
          r.interaction = await duplicateGroup(page, target.groupId);
        }
        if (["erase", "group-error"].includes(target.interaction))
          await recordAxe(page, axeSource, r, stage);
        await page.screenshot({
          path: path.join(shots, `ac12-${target.name}-${width}-${scheme}-${mode}.png`),
          fullPage: true,
        });
      } catch (err) {
        r.error = `${stage}: ${String(err.message).split("\n")[0]}`.slice(0, 200);
      } finally {
        results.push(r);
        await context.close();
      }
    }
  }
  return results;
}
