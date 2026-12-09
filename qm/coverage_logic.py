"""
FR #375 - Query logic comparison for the coverage assessment.

Compares the detection logic of a candidate analytic with existing analytics,
from the query text only (no query is run). Pure Python, with no Django import,
so it can be unit-tested without a database (see qm/test_coverage_logic.py).

Supported query languages:
  - ``powerquery``: SentinelOne PowerQuery (S1QL 2.0).
  - ``kql``: Kusto Query Language (Microsoft Defender, Microsoft Sentinel).
Any other language is compared as normalized text only.

Design (several rules follow the overlap check of ADEF, the Agentic Detection
Engineering Framework, https://github.com/nebulock-inc/agentic-detection-engineering-framework,
MIT license; no ADEF code is copied here):
  - Only the filter part of a query is compared. Display stages (e.g.
    ``| columns``, ``| project``, ``| sort``) say nothing about what a query
    detects and are ignored. Other stages (e.g. ``| group``, ``| summarize``)
    are kept as "post stages" and must be identical for a duplicate.
  - A query is read as a list of conditions (``field operator value(s)``)
    joined by ``and`` / ``or`` / ``not`` and parentheses. In PowerQuery,
    conditions separated by spaces only are joined by an implicit ``and``
    (as in the PowerQuery grammar).
  - ``duplicate`` means identical canonical forms (conditions sorted within
    each AND run, order kept across ``or`` / ``not`` / parentheses), never a
    similarity threshold: two queries sharing all conditions but one can
    match disjoint events.
  - ``contained_in`` / ``contains`` are only claimed for queries that are pure
    ANDs of conditions, without post stages, on the same connector. One
    query's conditions must all appear in the other (an ``in`` list on one
    side may also be a subset of the other's list).
  - Different query languages are ``unassessed``: no score is given. A query
    that cannot be read as a list of conditions is compared as text only:
    also ``unassessed`` (method ``similarity``), as containment is not
    assessed, unless the texts are identical (``duplicate``).
  - Values are only lowercased for case-insensitive operators: a case-only
    difference makes two queries different (a recall cost, never a false
    duplicate).
"""
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher

POWERQUERY = 'powerquery'
KQL = 'kql'

# Stages that only change how results are displayed (not what is detected)
_PQ_DISPLAY_STAGES = frozenset({'columns', 'sort', 'limit'})
_KQL_DISPLAY_STAGES = frozenset({
    'project', 'project-away', 'project-keep', 'project-rename', 'project-reorder',
    'sort', 'order', 'take', 'limit', 'top', 'distinct', 'render',
})
# KQL stages that combine several sources: containment is never claimed
_KQL_COMPLEX_STAGES = frozenset({'join', 'union', 'lookup'})

# KQL operators that compare strings case-insensitively (their *_cs variants do not)
_KQL_CASE_INSENSITIVE_OPS = frozenset({
    '=~', '!~', 'in~', '!in~', 'has', '!has', 'has_any', 'has_all', 'contains', '!contains',
    'startswith', '!startswith', 'endswith', '!endswith', 'hasprefix', '!hasprefix',
    'hassuffix', '!hassuffix',
})

# Operators taking a list of values: an "in" list that is a subset of another
# list with the same operator family selects a subset of the events.
# A single-value equality belongs to the same family as the matching "in".
_LIST_FAMILIES = {
    POWERQUERY: {'=': 'eq', 'in': 'eq', 'in:matchcase': 'eq', 'in:anycase': 'eq_ci',
                 'contains': 'contains', 'contains:matchcase': 'contains', 'contains:anycase': 'contains_ci'},
    KQL: {'==': 'eq', 'in': 'eq', '=~': 'eq_ci', 'in~': 'eq_ci', 'has': 'has', 'has_any': 'has'},
}

_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<str>@?'(?:[^'\\]|\\.)*'|@?"(?:[^"\\]|\\.)*")
  | (?P<num>\d[\w.]*)
  | (?P<op>==|!=|=~|!~|<=|>=|<>|\.\.|[=<>!|(),;\[\]{}+\-*/%:])
  | (?P<word>[A-Za-z_$][\w.:$~\-]*)
  | (?P<other>.)
""", re.VERBOSE | re.DOTALL)

_STRUCTURE = frozenset({'and', 'or', 'not', '(', ')'})
_OPENING = {'(': ')', '[': ']', '{': '}'}

# Separators used to split literal values into distinctive terms (value index)
_VALUE_SPLIT_RE = re.compile(r"""(?:\\|/|\.\*\??|\.\+\??|[\s^$()|\[\]{}*?+,;"'=<>%!#&])+""")
_MIN_VALUE_LENGTH = 4
# Regex escapes that are character classes or anchors (\b, \s, \d, ...), not
# literal characters: removed from regex values, so that "\bpip" gives "pip"
_REGEX_ESCAPE_RE = re.compile(r'\\(?:[bBsSdDwWAzZGntrfv]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})')
# Operator words (with their modifiers, e.g. contains:anycase), skipped when
# looking for the field a value belongs to
_OPERATOR_WORDS = frozenset({
    'in', 'contains', 'matches', 'regex', 'like', 'startswith', 'endswith', 'has', 'has_any', 'has_all',
    'hasprefix', 'hassuffix', 'between', 'has_cs', 'contains_cs', 'startswith_cs', 'endswith_cs', 'in~',
})


# File extensions stripped to index the stem of a file name too, so that
# "secretsdump.py" also matches "secretsdump"
_FILE_EXTENSIONS = frozenset({
    'py', 'pyc', 'exe', 'dll', 'sys', 'scr', 'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'vbs', 'vbe', 'js',
    'jse', 'wsf', 'hta', 'lnk', 'msi', 'jar', 'sh', 'bash', 'so', 'elf', 'bin', 'pl', 'rb', 'php', 'cpl', 'ocx',
})
_PLAIN_WORD_RE = re.compile(r'^[a-z]+$')


class QueryParseError(ValueError):
    """The query could not be read as a list of conditions."""


@dataclass(frozen=True)
class Predicate:
    """One condition: ``field op value`` (``values`` is a tuple, sorted for lists)."""
    field: str
    op: str
    values: tuple = ()
    is_list: bool = False

    @property
    def key(self):
        if self.is_list:
            return f"{self.field} {self.op} ({','.join(self.values)})"
        if self.values:
            return f"{self.field} {self.op} {self.values[0]}"
        return f"{self.field} {self.op}"


@dataclass
class ParsedQuery:
    """Normalized view of a query, used to compare it with other queries."""
    language: str
    ok: bool = False                      # the filter part was read as conditions
    error: str = ''
    predicates: list = field(default_factory=list)
    keys: frozenset = frozenset()         # predicate keys (for similarity)
    canonical: str = ''                   # order-insensitive within AND runs, plus post stages
    conjunctive: bool = False             # pure AND of conditions
    post_stages: tuple = ()               # non-display stages after the filter
    complex: bool = False                 # several statements / sources
    values: frozenset = frozenset()       # distinctive literal terms (value index)
    normalized: str = ''                  # whitespace/case-normalized text (fallback)

    @property
    def containment_assessable(self):
        return self.ok and self.conjunctive and not self.post_stages and not self.complex and bool(self.predicates)


# --- Tokenization ------------------------------------------------------------

def _tokenize(text):
    tokens = []
    for m in _TOKEN_RE.finditer(text or ''):
        kind = m.lastgroup
        if kind in ('ws', 'comment'):
            continue
        tokens.append((kind, m.group()))
    return tokens


def _split(tokens, separator):
    """Split tokens on a separator operator found outside brackets."""
    parts, current, depth = [], [], 0
    for kind, text in tokens:
        if kind == 'op' and text in _OPENING:
            depth += 1
        elif kind == 'op' and text in _OPENING.values():
            depth = max(0, depth - 1)
        if kind == 'op' and text == separator and depth == 0:
            parts.append(current)
            current = []
        else:
            current.append((kind, text))
    parts.append(current)
    return parts


def _stage_text(tokens):
    return ' '.join(text for _, text in tokens)


def _string_content(text):
    """Content of a quoted string token, without its quotes (and KQL '@' prefix)."""
    if text.startswith('@'):
        text = text[1:]
    return text[1:-1]


# --- Conditions --------------------------------------------------------------

def _is_case_insensitive(language, op):
    if language == POWERQUERY:
        return 'anycase' in op
    if language == KQL:
        return op in _KQL_CASE_INSENSITIVE_OPS
    return False


def _norm_value(language, kind, text, case_insensitive):
    value = _string_content(text) if kind == 'str' else text
    return value.lower() if case_insensitive or kind == 'word' else value


def _consume_group(tokens, i):
    """Return (index after the bracket group starting at i, tokens inside it)."""
    opening = tokens[i][1]
    closing = _OPENING[opening]
    depth, j = 0, i
    while j < len(tokens):
        kind, text = tokens[j]
        if kind == 'op' and text == opening:
            depth += 1
        elif kind == 'op' and text == closing:
            depth -= 1
            if depth == 0:
                return j + 1, tokens[i + 1:j]
        j += 1
    raise QueryParseError('Unbalanced brackets')


def _at_boundary(tokens, i):
    """True if position i ends a condition (end, 'and', 'or' or ')')."""
    if i >= len(tokens):
        return True
    kind, text = tokens[i]
    return (kind == 'word' and text.lower() in ('and', 'or')) or (kind == 'op' and text == ')')


def _starts_term(tokens, i):
    """True if position i starts a new condition, a negation or a parenthesized group."""
    if i >= len(tokens):
        return False
    kind, text = tokens[i]
    if kind in ('word', 'str', 'num'):
        return True
    return kind == 'op' and (text == '(' or (text == '!' and i + 1 < len(tokens) and tokens[i + 1] == ('op', '(')))


def _ends_condition(tokens, i, language):
    """True if a condition can end at position i. In PowerQuery, a condition
    directly followed by another one is joined to it by an implicit 'and'."""
    return _at_boundary(tokens, i) or (language == POWERQUERY and _starts_term(tokens, i))


def _parse_predicate(tokens, i, language):
    """Parse one condition starting at i. Return (Predicate, next index)."""
    kind, text = tokens[i]

    # Free-text search (a bare string or number)
    if kind in ('str', 'num'):
        return Predicate('*', 'search', (_norm_value(language, kind, text, False),)), i + 1

    if kind != 'word':
        raise QueryParseError(f"Unexpected token '{text}'")

    # Field, or function call used as a field (e.g. isnotempty(x), len(x))
    i += 1
    if i < len(tokens) and tokens[i] == ('op', '('):
        i, inner = _consume_group(tokens, i)
        field_name = f"{text}({_stage_text(inner)})"
    else:
        field_name = text.lower() if language == POWERQUERY else text

    # Unary condition (e.g. a boolean function call)
    if _at_boundary(tokens, i):
        return Predicate(field_name, 'is'), i

    # Operator
    op_kind, op = tokens[i]
    i += 1
    if op_kind == 'op' and op == '!' and i < len(tokens) and tokens[i][0] == 'word':
        op = '!' + tokens[i][1]
        i += 1
    elif op_kind == 'word':
        op = op.lower()
        if op == 'matches' and i < len(tokens) and tokens[i] == ('word', 'regex'):
            op = 'matches regex'
            i += 1
    elif op_kind != 'op':
        raise QueryParseError(f"Unexpected operator '{op}'")
    op = op.lower()
    if op == '<>':
        op = '!='
    case_insensitive = _is_case_insensitive(language, op)

    # Unary operator without value
    if _at_boundary(tokens, i):
        return Predicate(field_name, op), i

    # Value: list in parentheses, function call, or single token
    v_kind, v_text = tokens[i]
    if v_kind == 'op' and v_text == '(':
        i, inner = _consume_group(tokens, i)
        values = sorted({
            _norm_value(language, k, t, case_insensitive)
            for k, t in inner if not (k == 'op' and t == ',')
        })
        predicate = Predicate(field_name, op, tuple(values), is_list=True)
    elif v_kind == 'word' and i + 1 < len(tokens) and tokens[i + 1] == ('op', '('):
        j, inner = _consume_group(tokens, i + 1)
        predicate = Predicate(field_name, op, (f"{v_text.lower()}({_stage_text(inner)})",))
        i = j
    elif v_kind in ('str', 'num', 'word') or (v_kind == 'op' and v_text == '*'):
        predicate = Predicate(field_name, op, (_norm_value(language, v_kind, v_text, case_insensitive),))
        i += 1
    else:
        raise QueryParseError(f"Unexpected value '{v_text}'")

    if not _ends_condition(tokens, i, language):
        raise QueryParseError(f"Unexpected token '{tokens[i][1]}' after a condition")
    return predicate, i


def _parse_expression(tokens, language):
    """Read a filter expression as a list of Predicate and structure tokens."""
    items, i = [], 0
    while i < len(tokens):
        kind, text = tokens[i]
        low = text.lower()
        # Two terms side by side (no 'and' / 'or' between them)
        if items and (isinstance(items[-1], Predicate) or items[-1] == ')') and _starts_term(tokens, i) \
                and not (kind == 'word' and low in ('and', 'or')):
            if language != POWERQUERY:
                raise QueryParseError(f"Missing 'and' / 'or' before '{text}'")
            items.append('and')
        if kind == 'op' and text in ('(', ')'):
            items.append(text)
            i += 1
        elif kind == 'word' and low in ('and', 'or', 'not'):
            items.append(low)
            i += 1
        elif kind == 'op' and text == '!' and i + 1 < len(tokens) and tokens[i + 1] == ('op', '('):
            items.append('not')
            i += 1
        else:
            predicate, i = _parse_predicate(tokens, i, language)
            items.append(predicate)
    if not any(isinstance(item, Predicate) for item in items):
        raise QueryParseError('No condition found')
    return items


def _canonical(items):
    """Order-insensitive within each AND run, order-sensitive across or/not/parentheses."""
    out, run, i = [], [], 0
    while i < len(items):
        item = items[i]
        if item == 'not' and i + 1 < len(items):
            nxt = items[i + 1]
            if isinstance(nxt, Predicate):
                run.append(f"not {nxt.key}")
                i += 2
                continue
            out.extend(sorted(run))
            run.clear()
            out.append('not')
        elif item == 'and':
            pass
        elif isinstance(item, Predicate):
            run.append(item.key)
        else:
            out.extend(sorted(run))
            run.clear()
            out.append(item)
        i += 1
    out.extend(sorted(run))
    return ' '.join(out)


# --- Values (distinctive terms, for the value index) -------------------------

def value_terms(value, regex=False):
    """Split a literal value into distinctive terms (lowercased, >= 4 chars, not only digits).

    Escaped dots are kept (``psexec\\.exe`` -> ``psexec.exe``); path separators,
    regex wildcards and anchors split the value. For a regex value (``regex``),
    escapes such as ``\\b`` or ``\\s`` are removed first (``\\bpip`` -> ``pip``).
    """
    text = value.replace('\\\\', '\\')
    if regex:
        text = _REGEX_ESCAPE_RE.sub(' ', text)
    text = text.lower().replace('\\.', '.')
    terms = set()
    for term in _VALUE_SPLIT_RE.split(text):
        term = term.strip('._-')
        if len(term) >= _MIN_VALUE_LENGTH and not term.isdigit():
            terms.add(term)
            stem = term_stem(term)
            if stem != term and len(stem) >= _MIN_VALUE_LENGTH:
                terms.add(stem)
    return terms


def term_stem(term):
    """File name without its extension (``secretsdump.py`` -> ``secretsdump``), else the term itself."""
    stem, dot, extension = term.rpartition('.')
    return stem if dot and stem and extension in _FILE_EXTENSIONS else term


def is_plain_word(term):
    """True for a term made of letters only (e.g. ``security``), i.e. not a file name, domain, hash..."""
    return bool(_PLAIN_WORD_RE.match(term))


def _is_operator_word(text):
    low = text.lower().lstrip('!')
    return low in _OPERATOR_WORDS or low.split(':', 1)[0] in _OPERATOR_WORDS


def _value_context(tokens, i):
    """(field, is_regex) of the string token at i: the field is the nearest word
    before it, skipping the other values of a list and the operator."""
    is_regex = False
    j = i - 1
    while j >= 0:
        kind, text = tokens[j]
        if kind in ('str', 'num') or (kind == 'op' and text in ('(', ',', '=', '==', '!=', '=~', '!~', '!', ':',
                                                                '<', '>', '<=', '>=', '<>')):
            j -= 1
        elif kind == 'word' and _is_operator_word(text):
            is_regex = is_regex or 'matches' in text.lower() or 'regex' in text.lower()
            j -= 1
        elif kind == 'word':
            return text.lower(), is_regex
        else:
            break
    return None, is_regex


def _values_from_tokens(tokens, ignored_fields=frozenset()):
    """Distinctive terms of the string values of a query, except the values of ``ignored_fields``
    (lowercased field names, e.g. endpoint.os: their values are common to many analytics)."""
    terms = set()
    for i, (kind, text) in enumerate(tokens):
        if kind == 'str':
            field_name, is_regex = _value_context(tokens, i)
            if field_name in ignored_fields:
                continue
            terms |= value_terms(_string_content(text), regex=is_regex)
    return frozenset(terms)


# --- Query parsing per language ----------------------------------------------

def _stages(tokens, language):
    """Return (source, filter stages, post stages, complex) for a query."""
    if language == KQL:
        statements = [s for s in _split(tokens, ';') if s]
        if not statements:
            raise QueryParseError('Empty query')
        is_complex = len(statements) > 1
        stages = _split(statements[-1], '|')
        source_tokens = stages[0]
        if len(source_tokens) == 1 and source_tokens[0][0] == 'word':
            source = source_tokens[0][1]
        else:
            source = _stage_text(source_tokens)
            is_complex = True
        filters, post = [], []
        for stage in stages[1:]:
            if not stage:
                continue
            command = stage[0][1].lower() if stage[0][0] == 'word' else ''
            if command in ('where', 'filter') and not post:
                filters.append(stage[1:])
            elif command in _KQL_DISPLAY_STAGES:
                continue
            else:
                post.append(_stage_text(stage))
                if command in _KQL_COMPLEX_STAGES:
                    is_complex = True
        return source, filters, post, is_complex

    # PowerQuery: the first stage is the filter; "| filter" stages before any
    # other processing stage are ANDed to it.
    stages = _split(tokens, '|')
    filters = [stages[0]] if stages[0] else []
    post = []
    for stage in stages[1:]:
        if not stage:
            continue
        command = stage[0][1].lower() if stage[0][0] == 'word' else ''
        if command == 'filter' and not post:
            filters.append(stage[1:])
        elif command in _PQ_DISPLAY_STAGES:
            continue
        else:
            post.append(_stage_text(stage))
    return None, filters, post, False


def parse_query(query, language, ignored_value_fields=frozenset()):
    """Parse a query into a ParsedQuery. Never raises: unreadable queries get ok=False.

    ``ignored_value_fields``: lowercased field names whose values are not
    distinctive terms (see ParsedQuery.values).
    """
    tokens = _tokenize(query)
    parsed = ParsedQuery(
        language=language,
        normalized=re.sub(r'\s+', ' ', ' '.join(text for _, text in tokens)).strip().lower(),
        values=_values_from_tokens(tokens, frozenset(f.lower() for f in ignored_value_fields)),
    )
    if language not in (POWERQUERY, KQL):
        parsed.error = f"Unsupported query language '{language}'"
        return parsed
    if any(kind == 'other' for kind, _ in tokens):
        parsed.error = 'Unexpected character in the query'
        return parsed

    try:
        source, filters, post, is_complex = _stages(tokens, language)
        items = []
        # Several filter stages are ANDed (each one between parentheses if needed)
        expressions = [_parse_expression(f, language) for f in filters if f]
        for n, expression in enumerate(expressions):
            if n:
                items.append('and')
            needs_parens = len(expressions) > 1 and 'or' in expression
            items.extend(['('] + expression + [')'] if needs_parens else expression)
        if source is not None:
            # KQL: the table is a condition of its own, so that queries on
            # different tables never contain each other
            table = Predicate('$table', '==', (source,))
            items = [table] + (['and'] + items if items else [])
    except QueryParseError as e:
        parsed.error = str(e)
        return parsed

    predicates = [item for item in items if isinstance(item, Predicate)]
    parsed.ok = True
    parsed.predicates = predicates
    parsed.keys = frozenset(p.key for p in predicates)
    parsed.post_stages = tuple(post)
    parsed.complex = is_complex
    parsed.conjunctive = not any(item in ('or', 'not', '(', ')') for item in items if isinstance(item, str))
    parsed.canonical = _canonical(items) + ''.join(f" | {stage}" for stage in post)
    return parsed


# --- Comparison --------------------------------------------------------------

def _narrower_or_equal(narrow, broad, language):
    """True if condition ``narrow`` selects a subset of the events selected by ``broad``."""
    if narrow.key == broad.key:
        return True
    if narrow.field != broad.field:
        return False
    families = _LIST_FAMILIES.get(language, {})
    family = families.get(narrow.op)
    if family is None or family != families.get(broad.op):
        return False
    return set(narrow.values) <= set(broad.values)


def _covers(narrow, broad):
    """True if every condition of ``broad`` is matched by a narrower-or-equal condition of ``narrow``."""
    return all(
        any(_narrower_or_equal(q, p, narrow.language) for q in narrow.predicates)
        for p in broad.predicates
    )


def _jaccard(a, b):
    return len(a & b) / len(a | b) if a and b else 0.0


def _result(logic_type, method, similarity, reasoning):
    return {
        'type': logic_type,
        'method': method,
        'similarity': None if similarity is None else round(similarity, 2),
        'reasoning': reasoning,
    }


def classify(candidate, existing, same_connector):
    """Classify the logic of ``existing`` relative to ``candidate`` (two ParsedQuery).

    Returns {type, method, similarity, reasoning}, where type is one of
    duplicate | contained_in | contains | complementary | unassessed, from the
    candidate's point of view (unassessed: different query languages, method
    None, or a query that could not be parsed, method 'similarity'):
      - contained_in: the existing analytic already matches everything the candidate matches.
      - contains: the candidate matches everything the existing analytic matches (and more).
    """
    if candidate.language != existing.language:
        return _result(
            'unassessed', None, None,
            f"Different query languages ({candidate.language} vs {existing.language}): logic not compared.",
        )

    if not (candidate.ok and existing.ok):
        if candidate.normalized and candidate.normalized == existing.normalized:
            return _result('duplicate', 'exact', 1.0, 'Identical query text after normalization.')
        # Text similarity says nothing about containment: unassessed, not complementary
        ratio = SequenceMatcher(None, candidate.normalized, existing.normalized).ratio()
        if not (candidate.ok or existing.ok):
            unreadable = 'Neither query could'
        elif not candidate.ok:
            unreadable = 'The candidate query could not'
        else:
            unreadable = "The existing analytic's query could not"
        return _result(
            'unassessed', 'similarity', ratio,
            f"{unreadable} be read as a list of conditions: compared as text only "
            '(only an identical text is detected as a duplicate; containment is not assessed).',
        )

    if candidate.canonical == existing.canonical:
        return _result('duplicate', 'exact', 1.0, 'Identical detection logic after normalization.')

    similarity = _jaccard(candidate.keys, existing.keys)
    if same_connector and candidate.containment_assessable and existing.containment_assessable:
        candidate_narrower = _covers(candidate, existing)
        existing_narrower = _covers(existing, candidate)
        if candidate_narrower and existing_narrower:
            return _result('duplicate', 'predicate', 1.0, 'Equivalent conditions written differently.')
        if candidate_narrower:
            return _result(
                'contained_in', 'predicate', similarity,
                'All the conditions of the existing analytic are in the candidate (or are broader): '
                'the candidate only matches a subset of what the existing analytic already matches.',
            )
        if existing_narrower:
            return _result(
                'contains', 'predicate', similarity,
                'All the conditions of the candidate are in the existing analytic (or are broader): '
                'the existing analytic only matches a subset of what the candidate matches.',
            )
        reason = ''
    elif not same_connector:
        reason = ' Containment not assessed: different connectors.'
    else:
        reason = ' Containment not assessed: the queries use OR/NOT, parentheses or processing stages.'

    shared = len(candidate.keys & existing.keys)
    return _result(
        'complementary', 'predicate', similarity,
        f"Distinct detection logic: {shared} of {len(candidate.keys | existing.keys)} conditions shared.{reason}",
    )
