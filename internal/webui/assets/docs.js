"use strict";

(function () {
  function parseEndpointsFromYAML(yamlText) {
    var lines = yamlText.split(/\r?\n/);
    var inPaths = false;
    var currentPath = "";
    var currentMethod = "";
    var endpoints = [];

    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (/^paths:\s*$/.test(line)) {
        inPaths = true;
        continue;
      }
      if (inPaths && /^[A-Za-z]/.test(line)) {
        break;
      }
      if (!inPaths) {
        continue;
      }

      var pathMatch = line.match(/^  (\/[^:]*):\s*$/);
      if (pathMatch) {
        currentPath = pathMatch[1];
        currentMethod = "";
        continue;
      }

      var methodMatch = line.match(/^    (get|post|put|delete|patch):\s*$/);
      if (methodMatch && currentPath) {
        currentMethod = methodMatch[1].toUpperCase();
        endpoints.push({
          method: currentMethod,
          path: currentPath,
          summary: ""
        });
        continue;
      }

      var summaryMatch = line.match(/^      summary:\s*(.+)\s*$/);
      if (summaryMatch && endpoints.length > 0 && currentMethod) {
        endpoints[endpoints.length - 1].summary = summaryMatch[1].replace(/^["']|["']$/g, "");
      }
    }

    return endpoints;
  }

  function renderEndpoints(endpoints) {
    var container = document.getElementById("endpoints-list");
    container.innerHTML = "";

    endpoints.forEach(function (ep) {
      var card = document.createElement("div");
      card.className = "endpoint-card";

      var main = document.createElement("div");
      main.className = "endpoint-main";

      var badge = document.createElement("span");
      badge.className = "method-badge method-" + ep.method.toLowerCase();
      badge.textContent = ep.method;

      var pathEl = document.createElement("span");
      pathEl.className = "endpoint-path";
      pathEl.textContent = ep.path;

      main.appendChild(badge);
      main.appendChild(pathEl);

      var summaryEl = document.createElement("span");
      summaryEl.className = "endpoint-summary";
      summaryEl.textContent = ep.summary;

      card.appendChild(main);
      card.appendChild(summaryEl);
      container.appendChild(card);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    fetch("/openapi.yaml")
      .then(function (r) { return r.text(); })
      .then(function (yamlText) {
        document.getElementById("openapi-raw").textContent = yamlText;
        renderEndpoints(parseEndpointsFromYAML(yamlText));
      })
      .catch(function (err) {
        document.getElementById("openapi-raw").textContent = "Failed to load /openapi.yaml: " + err.message;
      });
  });
})();
