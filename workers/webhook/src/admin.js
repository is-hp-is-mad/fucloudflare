// The management page of the webhook Worker (served at /admin/app.js).
// Everything shown comes from /admin/api/state and is put on the page as
// text, never as HTML: key names and the subjects of calls are other
// people's words.
(function () {
  "use strict";

  var state = null;
  var csrf = "";

  var MESSAGES = {
    csrf: "页面已过期，请刷新后再试",
    access_required: "登录已失效，请刷新页面重新登录",
    access_token_invalid: "登录已失效，请刷新页面重新登录",
    not_an_administrator: "当前账号不在管理员名单里",
    bad_address: "地址格式不对",
    too_many_recipients: "收件人太多",
    bad_total_per_hour: "合计上限要填 1 到 5000 的整数",
    name_required: "请填写名称",
    bad_per_hour: "每小时上限要填 1 到 1000 的整数",
    bad_recipients: "所选收件人不在收件人列表里",
    too_many_keys: "密钥数量已到上限",
    no_such_key: "这个密钥已经不在了",
    no_recipients: "还没有收件人",
    not_configured: "发信还没有配置好（发件地址或发信绑定）",
    send_failed: "发送失败",
    too_large: "内容太长",
    internal_error: "服务出错了，请稍后再试",
  };

  var RESULTS = {
    sent: ["已发送", "good"],
    failed: ["发送失败", "bad"],
    limited: ["超过上限", "warn"],
    test: ["测试已发送", "good"],
    test_failed: ["测试失败", "bad"],
  };

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, props, children) {
    var node = document.createElement(tag);
    var k;
    if (props) {
      for (k in props) {
        if (k === "class") node.className = props[k];
        else if (k === "text") node.textContent = props[k];
        else if (k.slice(0, 2) === "on") node.addEventListener(k.slice(2), props[k]);
        else if (props[k] === true) node.setAttribute(k, "");
        else if (props[k] !== false && props[k] != null) node.setAttribute(k, props[k]);
      }
    }
    (children || []).forEach(function (c) {
      if (c != null) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function pad(n) {
    return n < 10 ? "0" + n : String(n);
  }

  function when(ms) {
    if (!ms) return "从未";
    var d = new Date(ms);
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " + pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function explain(code, data) {
    var text = MESSAGES[code] || "操作没有成功（" + code + "）";
    if (code === "bad_address" && data && data.address) text += "：" + data.address;
    if (code === "send_failed" && data && data.detail) text += "：" + data.detail;
    return text;
  }

  function api(path, body) {
    var opt = { method: body === undefined ? "GET" : "POST", headers: { accept: "application/json" }, credentials: "same-origin", cache: "no-store" };
    if (body !== undefined) {
      opt.headers["content-type"] = "application/json";
      opt.headers["x-csrf-token"] = csrf;
      opt.body = JSON.stringify(body);
    }
    return fetch("/admin/api/" + path, opt).then(function (r) {
      return r
        .json()
        .catch(function () {
          return null;
        })
        .then(function (data) {
          if (r.ok && data && data.ok !== false) return data;
          var code = (data && data.error) || "http_" + r.status;
          var err = new Error(explain(code, data));
          err.code = code;
          err.data = data;
          err.status = r.status;
          throw err;
        });
    });
  }

  function say(node, text, kind) {
    node.textContent = text || "";
    node.className = "result" + (kind ? " " + kind : "");
  }

  function banner(text) {
    var b = $("banner");
    b.textContent = text || "";
    b.hidden = !text;
  }

  /** Runs a change: the button is off while it runs, the answer's state is drawn, a failure is said next to it. */
  function run(button, resultNode, work, done) {
    button.disabled = true;
    if (resultNode) say(resultNode, "");
    return work()
      .then(function (data) {
        take(data);
        if (done) done(data);
      })
      .catch(function (e) {
        if (e.data && e.data.state) take(e.data.state);
        if (resultNode) say(resultNode, e.message, "bad");
        else banner(e.message);
      })
      .then(function () {
        button.disabled = false;
      });
  }

  function take(data) {
    if (!data || !data.settings) return;
    state = data;
    csrf = data.csrf || csrf;
    banner("");
    draw();
  }

  // ---------------------------------------------------------------- drawing ----

  function drawStatus() {
    var list = $("status");
    clear(list);
    var add = function (ok, text) {
      list.appendChild(el("li", { class: ok ? "good" : "bad", text: text }));
    };
    add(!!state.ready.from, state.ready.from ? "发件地址 " + state.ready.from : "还没有设置发件地址（变量 FROM）");
    add(state.ready.binding, state.ready.binding ? "发信绑定已就绪" : "还没有发信绑定（SEND_EMAIL）");
    var n = state.settings.recipients.length;
    add(n > 0, n > 0 ? "收件人 " + n + " 个" : "还没有收件人");
    var on = state.keys.filter(function (k) {
      return k.enabled;
    }).length;
    add(on > 0, on > 0 ? "可用密钥 " + on + " 个" : "还没有可用的密钥");
  }

  function drawUsage() {
    $("endpoint").textContent = state.endpoint;
    $("example").textContent =
      "curl -X POST " + state.endpoint + " \\\n" +
      '  -H "Authorization: Bearer 你的密钥" \\\n' +
      '  -H "Content-Type: application/json" \\\n' +
      "  -d '{\"title\": \"备份完成\", \"body\": \"今天的备份已经做完\"}'";
  }

  function drawSettings() {
    var s = state.settings;
    $("set-recipients").value = s.recipients.join("\n");
    $("set-sender").value = s.sender_name;
    $("set-prefix").value = s.subject_prefix;
    $("set-total").value = s.total_per_hour;
    $("set-total").max = state.limits.total_per_hour;
    $("from-line").textContent = state.ready.from ? "邮件从 " + state.ready.from + " 发出，最多 " + state.limits.recipients + " 个收件人" : "";
  }

  function recipientsText(k) {
    if (!k.recipients) return "全部";
    var live = k.recipients.filter(function (a) {
      return state.settings.recipients.indexOf(a) >= 0;
    });
    return live.length ? live.join("、") : "无（所选地址已不在列表里）";
  }

  function confirmButton(label, sure, onConfirm) {
    var armed = false;
    var timer = null;
    var b = el("button", { type: "button", class: "btn small danger", text: label });
    b.addEventListener("click", function () {
      if (!armed) {
        armed = true;
        b.textContent = sure;
        timer = setTimeout(function () {
          armed = false;
          b.textContent = label;
        }, 4000);
        return;
      }
      clearTimeout(timer);
      onConfirm(b);
    });
    return b;
  }

  function drawKeys() {
    var body = $("keys").tBodies[0];
    clear(body);
    state.keys.forEach(function (k) {
      var toggle = el("button", { type: "button", class: "btn small", text: k.enabled ? "停用" : "启用" });
      toggle.addEventListener("click", function () {
        run(toggle, null, function () {
          return api("keys/" + k.id, { enabled: !k.enabled });
        });
      });
      var edit = el("button", { type: "button", class: "btn small", text: "修改" });
      edit.addEventListener("click", function () {
        openEditor(k);
      });
      var del = confirmButton("删除", "确认删除", function (b) {
        run(b, null, function () {
          return api("keys/" + k.id + "/delete", {});
        });
      });
      body.appendChild(
        el("tr", null, [
          el("td", { class: "wrap", text: k.name }),
          el("td", null, [el("code", { text: k.shown })]),
          el("td", { text: k.used_this_hour + " / " + k.per_hour }),
          el("td", { class: "wrap", text: recipientsText(k) + (k.caller_may_choose ? "（调用方可选）" : "") }),
          el("td", { text: when(k.last_used_at) }),
          el("td", null, [el("span", { class: "tag " + (k.enabled ? "good" : "bad"), text: k.enabled ? "可用" : "已停用" })]),
          el("td", { class: "ops" }, [toggle, edit, del]),
        ])
      );
    });
    $("keys").hidden = !state.keys.length;
    $("keys-empty").hidden = !!state.keys.length;
  }

  function drawLog() {
    var body = $("log").tBodies[0];
    clear(body);
    state.log.forEach(function (e) {
      var r = RESULTS[e.result] || [e.result, ""];
      body.appendChild(
        el("tr", null, [
          el("td", { text: when(e.at) }),
          el("td", { class: "wrap", text: e.key_name }),
          el("td", null, [el("span", { class: "tag " + r[1], text: r[0] })]),
          el("td", { class: "wrap", text: e.subject }),
          el("td", { text: e.ip || "" }),
          el("td", { class: "wrap muted", text: e.detail || "" }),
        ])
      );
    });
    $("log").hidden = !state.log.length;
    $("log-empty").hidden = !!state.log.length;
    $("sent-hour").textContent = "最近一小时已发 " + state.sent_this_hour + " 封，合计上限 " + state.settings.total_per_hour;
  }

  function draw() {
    $("who").textContent = state.me.email || state.me.name || state.me.sub;
    $("build").textContent = state.build ? "版本 " + state.build : "";
    drawStatus();
    drawUsage();
    drawSettings();
    drawKeys();
    drawLog();
  }

  // ------------------------------------------------------------- key editor ----

  /** The form for a new key (k null) or for changing one. */
  function openEditor(k) {
    var host = $("key-editor");
    clear(host);
    var name = el("input", { type: "text", maxlength: "40" });
    var perHour = el("input", { type: "number", min: "1", max: String(state.limits.per_hour), step: "1" });
    name.value = k ? k.name : "";
    perHour.value = k ? k.per_hour : state.limits.default_per_hour;
    var all = el("input", { type: "checkbox" });
    all.checked = !k || !k.recipients;
    var boxes = state.settings.recipients.map(function (a) {
      var box = el("input", { type: "checkbox", value: a });
      box.checked = !!(k && k.recipients && k.recipients.indexOf(a) >= 0);
      return box;
    });
    var some = el(
      "div",
      { class: "checks" },
      boxes.map(function (box) {
        return el("label", { class: "check" }, [box, el("span", { text: box.value })]);
      })
    );
    var choose = el("input", { type: "checkbox" });
    choose.checked = !!(k && k.caller_may_choose);
    var sync = function () {
      some.hidden = all.checked;
    };
    all.addEventListener("change", sync);
    sync();
    var result = el("span", { class: "result" });
    var save = el("button", { type: "submit", class: "btn primary", text: k ? "保存修改" : "创建" });
    var cancel = el("button", { type: "button", class: "btn", text: "取消" });
    cancel.addEventListener("click", function () {
      clear(host);
    });
    var form = el("form", { class: "editor", autocomplete: "off" }, [
      el("h3", { text: k ? "修改密钥 " + k.name : "新建密钥" }),
      el("div", { class: "grid" }, [
        el("label", { class: "field" }, [el("span", { class: "label", text: "名称（给谁用的）" }), name]),
        el("label", { class: "field" }, [el("span", { class: "label", text: "每小时最多发几封" }), perHour]),
      ]),
      el("label", { class: "check" }, [all, el("span", { text: "发给全部收件人" })]),
      some,
      el("label", { class: "check" }, [choose, el("span", { text: "允许调用方在这些收件人里指定发给谁" })]),
      el("div", { class: "actions" }, [save, cancel, result]),
    ]);
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var picked = boxes
        .filter(function (b) {
          return b.checked;
        })
        .map(function (b) {
          return b.value;
        });
      if (!all.checked && !picked.length) return say(result, "请至少选一个收件人，或者选发给全部", "bad");
      var body = { name: name.value, per_hour: perHour.value, recipients: all.checked ? null : picked, caller_may_choose: choose.checked };
      run(
        save,
        result,
        function () {
          return api(k ? "keys/" + k.id : "keys", body);
        },
        function (data) {
          clear(host);
          if (data.created) reveal(data.created);
        }
      );
    });
    host.appendChild(form);
    name.focus();
  }

  function reveal(created) {
    $("reveal-name").textContent = created.name;
    $("reveal-key").textContent = created.key;
    $("reveal").hidden = false;
  }

  function copy(text, button) {
    var label = button.textContent;
    var told = function (t) {
      button.textContent = t;
      setTimeout(function () {
        button.textContent = label;
      }, 1500);
    };
    if (!navigator.clipboard || !navigator.clipboard.writeText) return told("请手动复制");
    navigator.clipboard.writeText(text).then(
      function () {
        told("已复制");
      },
      function () {
        told("请手动复制");
      }
    );
  }

  // ----------------------------------------------------------------- events ----

  $("settings-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var button = ev.target.querySelector("button[type=submit]");
    var result = $("settings-result");
    run(
      button,
      result,
      function () {
        return api("settings", {
          recipients: $("set-recipients").value.split(/[\s,;]+/).filter(Boolean),
          sender_name: $("set-sender").value,
          subject_prefix: $("set-prefix").value,
          total_per_hour: $("set-total").value,
        });
      },
      function () {
        say(result, "已保存", "good");
      }
    );
  });

  $("new-key").addEventListener("click", function () {
    if (state) openEditor(null);
  });

  $("reveal-close").addEventListener("click", function () {
    $("reveal-key").textContent = "";
    $("reveal").hidden = true;
  });

  $("copy-key").addEventListener("click", function () {
    copy($("reveal-key").textContent, $("copy-key"));
  });

  $("copy-endpoint").addEventListener("click", function () {
    copy($("endpoint").textContent, $("copy-endpoint"));
  });

  $("test-send").addEventListener("click", function () {
    var result = $("test-result");
    run(
      $("test-send"),
      result,
      function () {
        return api("test", {});
      },
      function (data) {
        say(result, "已发给 " + data.sent.recipients + " 个收件人，请查收", "good");
      }
    );
  });

  function load(button) {
    var work = function () {
      return api("state");
    };
    if (button) return run(button, null, work);
    return work().then(take, function (e) {
      banner(e.message);
    });
  }

  $("refresh").addEventListener("click", function () {
    load($("refresh"));
  });

  load(null);
})();
