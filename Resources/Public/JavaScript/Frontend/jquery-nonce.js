// A formcycle form evaluates expressions at runtime (for example the label of the
// navigation bar) through jQuery.globalEval, which runs the code in a new script
// element. Without the nonce of this script the content security policy of the
// page blocks that element and the expression fails. A page without a nonce
// keeps jQuery as it is.
//
// jQuery evaluates a script that an AJAX call fetched through the same function.
// That path stays without the nonce. Every other call that passes no nonce of its
// own gets the nonce of the page.
(function ($) {
  'use strict';

  var nonce = document.currentScript ? document.currentScript.nonce : '';
  if (!$ || !nonce) {
    return;
  }

  var globalEval = $.globalEval;
  $.globalEval = function (code, options, doc) {
    return globalEval.call(this, code, Object.assign({nonce: nonce}, options), doc);
  };

  if ($.ajaxSettings) {
    $.ajaxSettings.converters['text script'] = function (text) {
      globalEval.call($, text);
      return text;
    };
  }
})(window.jQuery);
