"use strict";

(function () {
  var state = {
    vendors: [],
    lastConfig: "",
    rpkiEnabled: false
  };

  function el(id) {
    return document.getElementById(id);
  }

  function splitTokens(raw) {
    return raw
      .split(/[\s,]+/)
      .map(function (s) { return s.trim(); })
      .filter(function (s) { return s.length > 0; });
  }

  // prefixModes are the generations the server can aggregate; the rest build
  // AS-path or AS-set filters, where -A and -H are rejected.
  var prefixModes = ["prefix-list", "eacl", "route-filter-list"];

  function parseOptionalInt(id) {
    var val = el(id).value.trim();
    if (!val) {
      return 0;
    }
    var n = parseInt(val, 10);
    return isNaN(n) || n < 0 ? 0 : n;
  }

  function buildPayload() {
    var payload = {
      vendor: el("vendor").value || "cisco",
      generation: el("generation").value || "prefix-list",
      address_family: el("af").value || "ipv4",
      name: el("name").value.trim() || "NN",
      objects: splitTokens(el("objects").value)
    };

    // The CLI offers origin as-lists only in bgpq4 mode, so the request uses
    // the same mode to keep the UI, curl, and CLI outputs identical.
    if (payload.generation === "as-list") {
      payload.compat = "bgpq4";
    }

    var backend = el("backend").value;
    if (backend) {
      payload.backend = backend;
    }

    var sources = splitTokens(el("sources").value);
    if (sources.length > 0) {
      payload.sources = sources;
    }

    var except = splitTokens(el("except").value);
    if (except.length > 0) {
      payload.except = except;
    }

    var prefixMode = prefixModes.indexOf(payload.generation) >= 0;
    if (prefixMode && el("aggregate").checked) {
      payload.aggregate = true;
    }
    if (prefixMode && el("hyperaggregate").checked) {
      payload.hyperaggregate = true;
    }
    if (el("strip_bogons").checked) {
      payload.strip_bogons = true;
    }
    if (el("validate_asns").checked) {
      payload.validate_asns = true;
    }
    if (el("sequence").checked) {
      payload.sequence = true;
    }
    if (el("fail_on_missing").checked) {
      payload.fail_on_missing = true;
    }
    if (prefixMode && !payload.hyperaggregate && state.rpkiEnabled && el("rpki_drop_invalid").checked) {
      payload.rpki_drop_invalid = true;
      var policy = el("unknown_origin_policy").value;
      if (policy && policy !== "keep") {
        payload.unknown_origin_policy = policy;
      }
    }

    var intFields = [
      "refine_low",
      "refine_high",
      "max_length",
      "max_depth",
      "max_prefixes",
      "as_number"
    ];

    intFields.forEach(function (field) {
      var v = parseOptionalInt(field);
      if (v > 0) {
        payload[field] = v;
      }
    });

    return payload;
  }

  function shellQuote(token) {
    if (/^[A-Za-z0-9_./:@,+-]+$/.test(token)) {
      return token;
    }
    return "'" + token.replace(/'/g, "'\\''") + "'";
  }

  // shortVendorFlags maps vendors to the short flags that select them in both
  // native and bgpq4 modes. Cisco is the default and needs none. Any other
  // vendor, such as mikrotik7, nokia-srl, or a template, is selected with
  // --vendor, which both modes accept.
  var shortVendorFlags = {
    "cisco": [],
    "cisco-xr": ["-X"],
    "arista": ["-e"],
    "juniper": ["-J"],
    "json": ["-j"],
    "bird": ["-b"],
    "openbgpd": ["-B"],
    "nokia": ["-N"],
    "nokia-md": ["-n"],
    "huawei": ["-U"],
    "huawei-xpl": ["-u"],
    "mikrotik6": ["-K"]
  };

  function vendorFlags(vendor) {
    if (Object.prototype.hasOwnProperty.call(shortVendorFlags, vendor)) {
      return shortVendorFlags[vendor];
    }
    return ["--vendor", shellQuote(vendor)];
  }

  // generationFlags returns the flags for the generation mode. In the modes
  // without an ASN of their own, as_number is the replacement ASN (-a).
  function generationFlags(p) {
    var asn = String(p.as_number || 0);
    switch (p.generation) {
      case "eacl":
        return withReplacementASN(["-E"], p);
      case "route-filter-list":
        return withReplacementASN(["-z"], p);
      case "as-set":
        return withReplacementASN(["-t"], p);
      case "as-path":
        return ["-f", asn];
      case "oas-path":
        return ["-G", asn];
      case "as-list":
        return ["-H", asn];
      default:
        return withReplacementASN([], p);
    }
  }

  function withReplacementASN(flags, p) {
    if (p.as_number) {
      flags.push("-a", String(p.as_number));
    }
    return flags;
  }

  function updateCommandPreviews() {
    var p = buildPayload();
    var bgpq4 = p.compat === "bgpq4";
    var flags = ["bgpsieve"];

    if (bgpq4) {
      flags.push("--compat", "bgpq4");
    }

    if (p.backend) {
      flags.push("-h", '"${IRRD_SERVER:?Set IRRD_SERVER to the address of the selected backend}"');
    }
    flags = flags.concat(vendorFlags(p.vendor));

    if (p.address_family === "ipv6") {
      flags.push("-6");
    } else if (p.address_family === "mixed") {
      flags.push("-x");
    }

    flags = flags.concat(generationFlags(p));

    if (p.aggregate) {
      flags.push("-A");
    }
    if (p.hyperaggregate) {
      // In bgpq4 mode -H selects origin as-lists, so hyper-aggregation is --hyper.
      flags.push(bgpq4 ? "--hyper" : "-H");
    }
    if (p.validate_asns) {
      flags.push("-w");
    }
    if (p.sequence) {
      flags.push("-s");
    }
    if (p.refine_low) {
      flags.push("-r", String(p.refine_low));
    }
    if (p.refine_high) {
      flags.push("-R", String(p.refine_high));
    }
    if (p.max_length) {
      flags.push("-m", String(p.max_length));
    }
    if (p.max_depth) {
      flags.push("-L", String(p.max_depth));
    }
    if (p.sources && p.sources.length > 0) {
      flags.push("-S", shellQuote(p.sources.join(",")));
    }
    if (p.name && p.name !== "NN") {
      flags.push("-l", shellQuote(p.name));
    }
    if (p.strip_bogons) {
      flags.push("--strip-bogons");
    }
    if (p.max_prefixes) {
      flags.push("--max-prefixes", String(p.max_prefixes));
    }
    if (p.fail_on_missing) {
      flags.push("--fail-on-missing");
    }
    if (p.rpki_drop_invalid) {
      flags.push("--rpki-vrps", '"${VRP_FILE:?Set VRP_FILE to a full local validator export}"', "--rpki-drop-invalid");
      if (p.unknown_origin_policy) {
        flags.push("--unknown-origin", p.unknown_origin_policy);
      }
    }

    (p.objects || []).forEach(function (obj) {
      flags.push(shellQuote(obj));
    });

    if (p.except && p.except.length > 0) {
      flags.push("EXCEPT");
      p.except.forEach(function (obj) {
        flags.push(shellQuote(obj));
      });
    }

    el("cli-preview").textContent = (p.backend ? "# Selected backend " + shellQuote(p.backend) + "\n" : "") + flags.join(" ");

    var origin = window.location.origin;
    var curlCmd = "curl -sS -X POST " + origin + "/v1/generate \\\n" +
      "  -H 'Content-Type: application/json' \\\n" +
      "  -H 'Accept: text/plain' \\\n" +
      "  -d " + shellQuote(JSON.stringify(p));
    el("curl-preview").textContent = curlCmd;
    syncGenerationControls(p);
  }

  function syncGenerationControls(p) {
    var prefixMode = prefixModes.indexOf(p.generation) >= 0;
    el("aggregate").disabled = !prefixMode || !!p.hyperaggregate;
    el("hyperaggregate").disabled = !prefixMode || !!p.aggregate || !!p.rpki_drop_invalid;
    el("rpki_drop_invalid").disabled = !prefixMode || !!p.hyperaggregate;
    el("unknown_origin_policy").disabled = !p.rpki_drop_invalid;
    el("generation-hint").hidden = p.compat !== "bgpq4";
  }

  function syncVendorCapabilities() {
    var selected = el("vendor").value;
    var spec = state.vendors.find(function (v) { return v.name === selected; });
    var genSel = el("generation");
    var prevGen = genSel.value;

    genSel.innerHTML = "";
    var gens = spec && spec.generations ? spec.generations : ["prefix-list"];
    gens.forEach(function (g) {
      var opt = document.createElement("option");
      opt.value = g;
      opt.textContent = g;
      genSel.appendChild(opt);
    });

    if (gens.indexOf(prevGen) >= 0) {
      genSel.value = prevGen;
    }

    var afSel = el("af");
    var mixedOpt = afSel.querySelector('option[value="mixed"]');
    if (mixedOpt) {
      var allowMixed = !!(spec && spec.supports_mixed_af);
      mixedOpt.disabled = !allowMixed;
      if (!allowMixed && afSel.value === "mixed") {
        afSel.value = "ipv4";
      }
    }

    updateCommandPreviews();
  }

  function renderStatus(data) {
    var healthEl = el("status-health");
    var cacheEl = el("status-cache");
    var limitsEl = el("status-limits");

    var healthy = data.status === "healthy";
    healthEl.textContent = healthy ? "Upstream: Healthy" : "Upstream: Degraded (stale fallback)";
    healthEl.className = "pill " + (healthy ? "pill-ok" : "pill-warn");

    var cache = data.cache || {};
    var ttlMin = Math.round((cache.ttl_seconds || 0) / 60);
    if (cache.state === "warming_up") {
      cacheEl.textContent = "Cache: warming up (" + (cache.entries || 0) + " entries · " + ttlMin + "m TTL)";
    } else {
      var pct = Math.round((cache.hit_rate || 0) * 100);
      cacheEl.textContent = "Cache: " + pct + "% hit rate · " + (cache.entries || 0) + " cached · " + ttlMin + "m TTL";
    }
    cacheEl.className = "pill pill-muted";

    var limits = data.limits || {};
    limitsEl.textContent = "Limits: max " + (limits.max_asns_unauth || 0) + " ASNs/req · " +
      (limits.rate_limit_rpm_per_ip || 0) + " req/min";
    limitsEl.className = "pill pill-muted";

    renderRPKIStatus(data.rpki || {});
  }

  // renderRPKIStatus shows the server's VRP table state and, when the server
  // has one, the RPKI request options.
  function renderRPKIStatus(rpki) {
    state.rpkiEnabled = !!rpki.enabled;
    el("rpki-options").hidden = !state.rpkiEnabled;

    var rpkiEl = el("status-rpki");
    rpkiEl.hidden = false;
    if (!state.rpkiEnabled) {
      rpkiEl.textContent = "Origin validation (RPKI) is off";
      rpkiEl.className = "pill pill-muted";
    }
    if (state.rpkiEnabled) {
      if (!rpki.loaded) {
        rpkiEl.textContent = "RPKI: VRPs not loaded";
        rpkiEl.className = "pill pill-warn";
      } else {
        var text = "RPKI: " + (rpki.vrp_count || 0).toLocaleString() + " VRPs";
        if (typeof rpki.age_seconds === "number") {
          text += " · " + formatAge(rpki.age_seconds) + " old";
        }
        rpkiEl.textContent = rpki.stale ? text + " (stale)" : text;
        rpkiEl.className = "pill " + (rpki.stale ? "pill-warn" : "pill-ok");
      }
    }

    updateCommandPreviews();
  }

  function formatAge(seconds) {
    var minutes = Math.round(seconds / 60);
    if (minutes < 120) {
      return minutes + "m";
    }
    return Math.round(minutes / 60) + "h";
  }

  function fetchStatusOnce() {
    fetch("/v1/status", { headers: { "Accept": "application/json" } })
      .then(function (r) {
        if (!r.ok) {
          throw new Error("status " + r.status);
        }
        return r.json();
      })
      .then(renderStatus)
      .catch(function () {
        el("status-health").textContent = "Upstream: status unavailable";
        el("status-health").className = "pill pill-warn";
      });
  }

  function loadServiceInfo() {
    fetch("/v1/info", { headers: { "Accept": "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (info) {
        // The format vendor needs a format string (-F) that this form doesn't
        // collect, so it's left out rather than offered and always rejected.
        state.vendors = (info.vendors || []).filter(function (v) { return v.name !== "format"; });
        var vendorSel = el("vendor");
        vendorSel.innerHTML = "";
        state.vendors.forEach(function (v) {
          var opt = document.createElement("option");
          opt.value = v.name;
          opt.textContent = v.name;
          vendorSel.appendChild(opt);
        });

        // Cisco is the CLI's default vendor, so the preview starts without a flag.
        if (state.vendors.some(function (v) { return v.name === "cisco"; })) {
          vendorSel.value = "cisco";
        }

        var backendSel = el("backend");
        backendSel.innerHTML = "";
        (info.backends || []).forEach(function (b) {
          var opt = document.createElement("option");
          opt.value = b;
          opt.textContent = b === info.default_backend ? b + " (default)" : b;
          backendSel.appendChild(opt);
        });

        if (info.default_backend) {
          backendSel.value = info.default_backend;
        }

        syncVendorCapabilities();
      })
      .catch(function () {
        el("form-error").textContent = "Could not load /v1/info metadata.";
      });
  }

  function renderStats(stats, cacheHeader, latencyMs, rpkiRequested) {
    var bar = el("stats-bar");
    bar.innerHTML = "";
    var chips = [
      "IPv4: " + (stats.ipv4_prefixes || 0),
      "IPv6: " + (stats.ipv6_prefixes || 0),
      "ASNs: " + (stats.asns || 0),
      "Suggested max-prefix: " + (stats.suggested_max_prefix || 0),
      "Bogons stripped: " + (stats.bogons_stripped || 0),
      "IRRd queries: " + (stats.irrd_queries || 0),
      "Cache: " + (cacheHeader || (stats.cache_hit ? "HIT" : "MISS")),
      "Latency: " + latencyMs + " ms"
    ];

    if (rpkiRequested) {
      chips.push(
        "RPKI valid: " + (stats.rpki_valid || 0),
        "RPKI not found: " + (stats.rpki_not_found || 0),
        "RPKI-Invalid dropped: " + (stats.rpki_dropped_invalid || 0)
      );
    }

    chips.forEach(function (text) {
      var span = document.createElement("span");
      span.className = "stat-chip";
      span.textContent = text;
      bar.appendChild(span);
    });
  }

  function handleGenerate(evt) {
    evt.preventDefault();
    el("form-error").textContent = "";

    var payload = buildPayload();
    if (!payload.objects || payload.objects.length === 0) {
      el("form-error").textContent = "Enter at least one IRR object, ASN, or prefix.";
      return;
    }

    var btn = el("generate-btn");
    btn.disabled = true;
    btn.textContent = "Generating…";

    var started = performance.now();
    fetch("/v1/generate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify(payload)
    })
      .then(function (resp) {
        var cacheHdr = resp.headers.get("X-Cache") || "";
        return resp.json().then(function (body) {
          return { ok: resp.ok, body: body, cacheHdr: cacheHdr };
        });
      })
      .then(function (res) {
        var elapsed = Math.round(performance.now() - started);
        if (!res.ok) {
          el("form-error").textContent = (res.body && res.body.detail) || "Request failed";
          return;
        }

        state.lastConfig = res.body.config || "";
        el("config-output").textContent = state.lastConfig || "(empty output)";
        renderStats(res.body.stats || {}, res.cacheHdr, elapsed, !!payload.rpki_drop_invalid);
        fetchStatusOnce();
      })
      .catch(function (err) {
        el("form-error").textContent = "Network error: " + err.message;
      })
      .finally(function () {
        btn.disabled = false;
        btn.textContent = "Generate Filter";
      });
  }

  function copyText(text, button, label) {
    if (!navigator.clipboard) {
      return;
    }
    navigator.clipboard.writeText(text).then(function () {
      button.textContent = "Copied";
      window.setTimeout(function () { button.textContent = label; }, 1200);
    });
  }

  function downloadConfig() {
    var content = state.lastConfig || el("config-output").textContent;
    var name = (el("name").value.trim() || "filter").replace(/[^A-Za-z0-9._-]/g, "_");
    var blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = name + ".txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  document.addEventListener("DOMContentLoaded", function () {
    el("generate-form").addEventListener("submit", handleGenerate);
    el("generate-form").addEventListener("input", updateCommandPreviews);
    el("generate-form").addEventListener("change", updateCommandPreviews);
    el("vendor").addEventListener("change", syncVendorCapabilities);
    el("refresh-status-btn").addEventListener("click", fetchStatusOnce);

    el("copy-config-btn").addEventListener("click", function () {
      copyText(state.lastConfig || el("config-output").textContent, el("copy-config-btn"), "Copy");
    });
    el("copy-cli-btn").addEventListener("click", function () {
      copyText(el("cli-preview").textContent, el("copy-cli-btn"), "Copy CLI");
    });
    el("copy-curl-btn").addEventListener("click", function () {
      copyText(el("curl-preview").textContent, el("copy-curl-btn"), "Copy curl");
    });
    el("download-config-btn").addEventListener("click", downloadConfig);

    loadServiceInfo();
    fetchStatusOnce();
    updateCommandPreviews();
  });
})();
