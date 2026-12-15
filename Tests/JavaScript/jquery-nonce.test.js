const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(
  path.join(__dirname, '../../Resources/Public/JavaScript/Frontend/jquery-nonce.js'),
  'utf8'
);

/**
 * Runs the script like the browser does, with the given nonce on the current
 * script and a jQuery whose globalEval records its calls.
 */
function load({nonce = 'page-nonce', currentScript = {nonce}, withJquery = true, withAjax = true} = {}) {
  const calls = [];
  const jQuery = {
    globalEval(code, options, doc) {
      calls.push({code, options, doc, receiver: this});
      return 'result';
    },
  };
  if (withAjax) {
    jQuery.ajaxSettings = {converters: {'text script': function () {}}};
  }
  const original = jQuery.globalEval;
  const sandbox = {document: {currentScript}, window: withJquery ? {jQuery} : {}};
  vm.runInNewContext(source, sandbox);

  return {jQuery, original, calls};
}

test('globalEval gets the nonce of the page', () => {
  const {jQuery, calls} = load();

  jQuery.globalEval('run()');

  assert.equal(calls[0].options.nonce, 'page-nonce');
});

test('globalEval keeps its result, receiver, options and document', () => {
  const {jQuery, calls} = load();

  const result = jQuery.globalEval('run()', {type: 'text/javascript'}, 'document');

  assert.equal(result, 'result');
  assert.equal(calls[0].receiver, jQuery);
  assert.equal(calls[0].options.type, 'text/javascript');
  assert.equal(calls[0].doc, 'document');
});

test('a nonce that the caller passes wins', () => {
  const {jQuery, calls} = load();

  jQuery.globalEval('run()', {nonce: 'own-nonce'});

  assert.equal(calls[0].options.nonce, 'own-nonce');
});

test('a script that an AJAX call fetched is evaluated without the nonce', () => {
  const {jQuery, calls} = load();

  const result = jQuery.ajaxSettings.converters['text script']('fetched()');

  assert.equal(result, 'fetched()');
  assert.equal(calls[0].code, 'fetched()');
  assert.equal(calls[0].options, undefined);
});

test('a jQuery without the AJAX module still gets the nonce wrapper', () => {
  const {jQuery, calls} = load({withAjax: false});

  jQuery.globalEval('run()');

  assert.equal(calls[0].options.nonce, 'page-nonce');
});

test('a page without a nonce keeps jQuery as it is', () => {
  const {jQuery, original} = load({nonce: ''});

  assert.equal(jQuery.globalEval, original);
});

test('a script without a current script element keeps jQuery as it is', () => {
  const {jQuery, original} = load({currentScript: null});

  assert.equal(jQuery.globalEval, original);
});

test('a page without jQuery does not fail', () => {
  assert.doesNotThrow(() => load({withJquery: false}));
});
