(function ($) {

	function xml2json(Xml) {
		var tempvalue, tempJson = {};
		$(Xml).each(function() {
			var tagName = ($(this).attr('id') || this.tagName);
			tempvalue = (this.childElementCount == 0) ? this.textContent : xml2json($(this).children());
			switch ($.type(tempJson[tagName])) {
				case 'undefined':
					tempJson[tagName] = tempvalue;
					break;
				case 'object':
					tempJson[tagName] = Array(tempJson[tagName]);
				case 'array':
					tempJson[tagName].push(tempvalue);
			}
		});
		return tempJson;
	}

	function setCookie (c_name, value, expiredays) {
		var exdate = new Date();
		exdate.setDate(exdate.getDate() + expiredays);
		document.cookie = c_name + '=' + encodeURIComponent(value) + ((expiredays == null) ? '' : '; expires=' + exdate.toUTCString()) + '; path=' + window.nps.web_base_url + '/; SameSite=Lax';
	}

	function getCookie (c_name) {
		if (document.cookie.length > 0) {
			var c_start = document.cookie.indexOf(c_name + '=');
			if (c_start != -1) {
				c_start = c_start + c_name.length + 1;
				var c_end = document.cookie.indexOf(';', c_start);
				if (c_end == -1) c_end = document.cookie.length;
				try {
					return decodeURIComponent(document.cookie.substring(c_start, c_end));
				} catch (e) {
					return document.cookie.substring(c_start, c_end);
				}
			}
		}
		return null;
	}

	function setchartlang (langobj,chartobj) {
		if ( $.type (langobj) == 'string' ) return langobj;
		if ( $.type (chartobj) == 'undefined' || chartobj === null ) return false;
		var flag = true;
		for (var key in langobj) {
			if (!Object.prototype.hasOwnProperty.call(langobj, key)) continue;
			var item = key;
			var children = (Object.prototype.hasOwnProperty.call(chartobj, item)) ? setchartlang (langobj[item],chartobj[item]) : setchartlang (langobj[item],undefined);
			switch ($.type(children)) {
				case 'string':
					if ($.type(chartobj[item]) != 'string' ) continue;
				case 'object':
					chartobj[item] = (children['value'] || children);
				default:
					flag = false;
			}
		}
		if (flag) { return {'value':(langobj[languages['current']] || langobj[languages['default']] || 'N/A')}}
	}

	$.fn.cloudLang = function () {
		$.ajax({
			type: 'GET',
			url: window.nps.web_base_url + '/static/page/languages.xml',
			dataType: 'xml',
			success: function (xml) {
				languages['content'] = xml2json($(xml).children())['content'];
				languages['menu'] = languages['content']['languages'];
				languages['default'] = languages['content']['default'];
				languages['navigator'] = (getCookie ('lang') || navigator.language || navigator.browserLanguage);
				for(var key in languages['menu']){
					$('#languagemenu').next().append('<li lang="' + escapeHtml(key) + '"><a class="dropdown-item" href="#"><img src="' + escapeHtml(window.nps.web_base_url) + '/static/img/flag/' + escapeHtml(key) + '.png"> ' + escapeHtml(languages['menu'][key]) +'</a></li>');
					if ( key == languages['navigator'] ) languages['current'] = key;
				}
				$('#languagemenu').attr('lang',(languages['current'] || languages['default']));
				$('body').setLang ('');
			}
		});
	};

	$.fn.setLang = function (dom) {
		if (!languages['content']) {
			return;
		}
		languages['current'] = $('#languagemenu').attr('lang');
		if ( dom == '' ) {
			$('#languagemenu span').text(' ' + languages['menu'][languages['current']]);
			if (languages['current'] != getCookie('lang')) setCookie('lang', languages['current']);
			if($("#table").length>0) $('#table').bootstrapTable('refreshOptions', { 'locale': languages['current']});
		}
		$.each($(dom + ' [langtag]'), function (i, item) {
			var index = $(item).attr('langtag');
			var string = languages['content'][index.toLowerCase()];
			switch ($.type(string)) {
				case 'string':
					break;
				case 'array':
					string = string[Math.floor((Math.random()*string.length))];
				case 'object':
					string = (string[languages['current']] || string[languages['default']] || null);
					break;
				default:
					string = 'Missing language string "' + index + '"';
					$(item).css('background-color','#ffeeba');
			}
			if($.type($(item).attr('placeholder')) == 'undefined') {
				$(item).text(string);
			} else {
				$(item).attr('placeholder', string);
			}
		});

		if ( !$.isEmptyObject(chartdatas) ) {
			setchartlang(languages['content']['charts'],chartdatas);
			for(var key in chartdatas){
				if ($('#'+key).length == 0) continue;
				if($.type(chartdatas[key]) == 'object') {
					charts[key] = echarts.getInstanceByDom(document.getElementById(key)) || echarts.init(document.getElementById(key));
					charts[key].setOption(chartdatas[key], true);
				}
			}
		}
	}

})(jQuery);

if ($.fn && $.fn.bootstrapTable && $.fn.bootstrapTable.defaults) {
	$.fn.bootstrapTable.defaults.iconsPrefix = 'fa';
}

$(document).ready(function () {
	$('body').cloudLang();
	$('body').on('click', 'li[lang]', function (e) {
		e.preventDefault();
		$('#languagemenu').attr('lang', $(this).attr('lang'));
		$('body').setLang('');
	});
	$('body').on('click', '#logout-link', function (e) {
		e.preventDefault();
		var form = document.getElementById('logout-form');
		if (form) {
			form.submit();
		}
	});
	$('body').on('click', '.js-history-back', function (e) {
		e.preventDefault();
		window.history.back();
	});
	$('body').on('click', '.js-submit-action', function (e) {
		e.preventDefault();
		var el = $(this);
		var action = el.attr('data-action');
		var url = el.attr('data-url');
		var id = parseInt(el.attr('data-id'), 10);
		var payload = { id: id };
		var statusAttr = el.attr('data-status');
		if (typeof statusAttr !== 'undefined' && statusAttr !== '') {
			payload.status = parseInt(statusAttr, 10);
		}
		submitform(action, url, payload);
	});
	$('body').on('click', '.js-submit-form', function (e) {
		e.preventDefault();
		var el = $(this);
		var action = el.attr('data-action');
		var url = el.attr('data-url');
		submitform(action, url, el.closest('form').serializeArray());
	});
});

var languages = {};
var charts = {};
var chartdatas = {};
var postsubmit;

function langreply(langstr) {
    if (!languages['content'] || !languages['content']['reply']) return langstr;
    var langobj = languages['content']['reply'][String(langstr || '').replace(/[\s,\.\?]*/g,"").toLowerCase()];
    if ($.type(langobj) == 'undefined') return langstr
    langobj = (langobj[languages['current']] || langobj[languages['default']] || langstr);
    return langobj
}

function submitform(action, url, postdata) {
    postsubmit = false;
    switch (action) {
        case 'start':
        case 'stop':
        case 'delete':
            var confirmMsg = 'Are you sure you want to ' + action + ' it?';
            if (languages['content'] && languages['content']['confirm'] && languages['content']['confirm'][action]) {
                var langobj = languages['content']['confirm'][action];
                confirmMsg = (langobj[languages['current']] || langobj[languages['default']] || confirmMsg);
            }
            if (! confirm(confirmMsg)) return;
            postsubmit = true;
        case 'add':
        case 'edit':
            $.ajax({
                type: "POST",
                url: url,
                data: postdata,
                success: function (res) {
                    alert(langreply(res.msg));
                    if (res.status) {
                        if (postsubmit) {document.location.reload();}else{history.back(-1);}
                    }
                },
                error: function (xhr) {
                    var msg = (xhr.responseJSON && xhr.responseJSON.msg) ? xhr.responseJSON.msg : (xhr.statusText || 'Request failed');
                    alert(langreply(msg));
                }
            });
    }
}

function changeunit(limit) {
    limit = Number(limit);
    if (!isFinite(limit) || limit < 0) {
        limit = 0;
    }
    var size = "";
    if (limit < 0.1 * 1024) {
        size = limit.toFixed(2) + "B";
    } else if (limit < 0.1 * 1024 * 1024) {
        size = (limit / 1024).toFixed(2) + "KB";
    } else if (limit < 0.1 * 1024 * 1024 * 1024) {
        size = (limit / (1024 * 1024)).toFixed(2) + "MB";
    } else {
        size = (limit / (1024 * 1024 * 1024)).toFixed(2) + "GB";
    }

    var sizeStr = size + "";
    var index = sizeStr.indexOf(".");
    var dou = sizeStr.substr(index + 1, 2);
    if (dou == "00") {
        return sizeStr.substring(0, index) + sizeStr.substr(index + 3, 2);
    }
    return size;
}

function escapeHtml(value) {
    if (value === null || value === undefined) {
        return '';
    }
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function safeHostUrl(scheme, host, location) {
    var proto = (scheme === 'http') ? 'http://' : 'https://';
    var h = String(host || '').replace(/[\s"'<>\\]/g, '');
    var loc = String(location || '/').replace(/[\s"'<>\\]/g, '');
    if (loc && loc.charAt(0) !== '/') {
        loc = '/' + loc;
    }
    return proto + h + loc;
}