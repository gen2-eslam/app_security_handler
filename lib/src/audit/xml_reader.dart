import 'dart:convert';

/// The namespaces that have a short name in [XmlElement.attributes], whatever the
/// file itself calls them.
const _namespaces = {
  'http://schemas.android.com/apk/res/android': 'android',
  'http://schemas.android.com/tools': 'tools',
  'http://www.w3.org/XML/1998/namespace': 'xml',
};

/// An XML file that cannot be read. It never has text of the file, which may be secret.
class XmlError implements Exception {
  const XmlError(this.message, this.line);

  final String message;
  final int line;

  @override
  String toString() => 'line $line: $message';
}

class XmlElement {
  XmlElement(this.name, this.line, [Map<String, String>? attributes])
    : attributes = attributes ?? {};

  final String name;
  final int line;

  /// By name, such as `android:name`.
  final Map<String, String> attributes;
  final List<XmlElement> children = [];
  final StringBuffer _text = StringBuffer();

  /// The text directly in this element.
  String get text => _text.toString();

  void addText(String text) => _text.write(text);

  String? operator [](String attribute) => attributes[attribute];

  Iterable<XmlElement> all(String name) =>
      children.where((each) => each.name == name);

  XmlElement? first(String name) => all(name).firstOrNull;
}

/// Reads the XML that Android and Apple use, and refuses everything else.
///
/// It knows no DTD and no entities of a file, so a file cannot make it read another file
/// or grow without an end.
XmlElement readXml(List<int> bytes) {
  const tooLarge = 16 * 1024 * 1024;
  if (bytes.length > tooLarge) throw const XmlError('The file is too large', 1);
  final String text;
  try {
    text = utf8.decode(bytes);
  } on FormatException {
    throw const XmlError('It is not UTF-8 text', 1);
  }
  return _XmlReader(text).read();
}

class _XmlReader {
  _XmlReader(this.source);

  final String source;
  int _at = 0;
  int _line = 1;
  int _counted = 0;

  static const _maxDepth = 256;
  static final _name = RegExp(r'[A-Za-z_\u0080-\uffff][\w.\-\u0080-\uffff]*');
  static final _space = RegExp(r'[ \t\r\n]*');
  static final _entity = RegExp('&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[a-z]+);');

  Never _fail(String message) => throw XmlError(message, _lineNow());

  int _lineNow() {
    for (; _counted < _at && _counted < source.length; _counted++) {
      if (source.codeUnitAt(_counted) == 0x0a) _line++;
    }
    return _line;
  }

  XmlElement read() {
    // Dart removes the mark at the start of a UTF-8 file itself.
    XmlElement? root;
    final open = <(XmlElement, String, Map<String, String>)>[];
    while (_at < source.length) {
      if (!source.startsWith('<', _at)) {
        final end = source.indexOf('<', _at);
        final text = source.substring(_at, end < 0 ? source.length : end);
        if (open.isNotEmpty) {
          open.last.$1.addText(_decoded(text));
        } else if (text.trim().isNotEmpty) {
          _fail('There is text outside of the first element');
        }
        _at += text.length;
      } else if (source.startsWith('<!--', _at)) {
        _after('-->', 4);
      } else if (source.startsWith('<![CDATA[', _at)) {
        if (open.isEmpty) _fail('There is text outside of the first element');
        final start = _at + 9;
        _after(']]>', 9);
        open.last.$1.addText(source.substring(start, _at - 3));
      } else if (source.startsWith('<?', _at)) {
        _after('?>', 2);
      } else if (source.startsWith('<!', _at)) {
        // Every plist names the DTD of Apple. It is never read.
        final start = _at;
        if (root != null || !source.startsWith('<!DOCTYPE', _at)) {
          _fail('A declaration is not allowed here');
        }
        _after('>', 2);
        if (source.substring(start, _at).contains('[')) {
          _fail('A DTD inside the file is not allowed');
        }
      } else if (source.startsWith('</', _at)) {
        _at += 2;
        final name = _qualifiedName();
        _skipSpace();
        if (open.isEmpty || open.last.$2 != name) {
          _fail('An element is closed that is not open');
        }
        _expect('>');
        open.removeLast();
      } else {
        if (root != null && open.isEmpty) _fail('There are two first elements');
        if (open.length >= _maxDepth) _fail('The elements are too deep');
        final (element, name, scope, closed) = _element(
          open.isEmpty ? const {} : open.last.$3,
        );
        root ??= element;
        if (open.isNotEmpty) open.last.$1.children.add(element);
        if (!closed) open.add((element, name, scope));
      }
    }
    if (open.isNotEmpty) _fail('The file ends too early');
    return root ?? _fail('There is no element');
  }

  (XmlElement, String, Map<String, String>, bool) _element(
    Map<String, String> outer,
  ) {
    final line = _lineNow();
    _expect('<');
    final name = _qualifiedName();
    final raw = <String, String>{};
    var closed = false;
    while (true) {
      final before = _at;
      _skipSpace();
      if (source.startsWith('/>', _at)) {
        _at += 2;
        closed = true;
        break;
      }
      if (source.startsWith('>', _at)) {
        _at++;
        break;
      }
      if (before == _at) _fail('An element is not closed');
      final attribute = _qualifiedName();
      _skipSpace();
      _expect('=');
      _skipSpace();
      final quote = source.startsWith('"', _at)
          ? '"'
          : source.startsWith("'", _at)
          ? "'"
          : _fail('The value of an attribute has no quotes');
      final start = _at + 1;
      _after(quote, 1);
      final value = source.substring(start, _at - 1);
      if (value.contains('<')) _fail('A value has a "<"');
      if (raw.containsKey(attribute)) _fail('An attribute is there twice');
      raw[attribute] = _decoded(value);
    }
    final scope = {
      ...outer,
      for (final MapEntry(:key, :value) in raw.entries)
        if (key == 'xmlns')
          '': value
        else if (key.startsWith('xmlns:'))
          key.substring(6): value,
    };
    final element = XmlElement(_resolved(name, scope, isElement: true), line);
    for (final MapEntry(:key, :value) in raw.entries) {
      if (key == 'xmlns' || key.startsWith('xmlns:')) continue;
      final resolved = _resolved(key, scope);
      if (element.attributes.containsKey(resolved)) {
        _fail('An attribute is there twice');
      }
      element.attributes[resolved] = value;
    }
    return (element, name, scope, closed);
  }

  String _resolved(
    String name,
    Map<String, String> scope, {
    bool isElement = false,
  }) {
    final colon = name.indexOf(':');
    if (colon < 0) return name;
    final prefix = name.substring(0, colon);
    final uri = prefix == 'xml'
        ? 'http://www.w3.org/XML/1998/namespace'
        : scope[prefix];
    if (uri == null) _fail('A namespace is not declared');
    return '${_namespaces[uri] ?? '{$uri}'}:${name.substring(colon + 1)}';
  }

  String _qualifiedName() {
    final first = _plainName();
    if (!source.startsWith(':', _at)) return first;
    _at++;
    return '$first:${_plainName()}';
  }

  String _plainName() {
    final name = _name.matchAsPrefix(source, _at)?.group(0);
    if (name == null) _fail('A name is missing');
    _at += name.length;
    return name;
  }

  void _skipSpace() => _at = _space.matchAsPrefix(source, _at)!.end;

  void _expect(String text) {
    if (!source.startsWith(text, _at)) _fail('"$text" is missing');
    _at += text.length;
  }

  void _after(String end, int from) {
    final found = source.indexOf(end, _at + from);
    if (found < 0) _fail('"$end" is missing');
    _at = found + end.length;
  }

  String _decoded(String text) {
    if (!text.contains('&')) return text;
    final result = StringBuffer();
    var from = 0;
    for (
      var next = text.indexOf('&');
      next >= 0;
      next = text.indexOf('&', from)
    ) {
      final match = _entity.matchAsPrefix(text, next);
      if (match == null) _fail('An "&" is not an entity');
      result
        ..write(text.substring(from, next))
        ..write(_character(match.group(1)!));
      from = match.end;
    }
    result.write(text.substring(from));
    return result.toString();
  }

  String _character(String entity) {
    const known = {'lt': '<', 'gt': '>', 'amp': '&', 'quot': '"', 'apos': "'"};
    if (!entity.startsWith('#')) {
      return known[entity] ?? _fail('An entity is not known');
    }
    final code = entity.startsWith('#x')
        ? int.parse(entity.substring(2), radix: 16)
        : int.parse(entity.substring(1));
    if (code == 0 || code > 0x10ffff || code >= 0xd800 && code <= 0xdfff) {
      _fail('A character does not exist');
    }
    return String.fromCharCode(code);
  }
}
