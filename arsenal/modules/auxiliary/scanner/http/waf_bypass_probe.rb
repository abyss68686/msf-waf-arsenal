##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
#
# Part of msf-waf-arsenal (https://github.com/abyss68686/msf-waf-arsenal)
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  # Attack-class canaries (classic signature tokens, not working exploits).
  CANARIES = {
    'sqli' => "' OR 1=1-- -",
    'xss' => '<script>alert(1)</script>',
    'lfi' => '../../../../etc/passwd',
    'rce' => ';cat /etc/passwd'
  }.freeze

  TECHNIQUES = %w[
    baseline case_random url_encode double_url_encode sql_inline_comment
    sql_versioned_comment whitespace_alt sql_comment_terminators
    xss_html_entities xss_tag_breaking null_byte path_dot_obfuscation
    param_padding best_fit_unicode
  ].freeze

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'HTTP WAF Evasion / Bypass Probe',
        'Description' => %q{
          Measures how a Web Application Firewall responds to a catalog of
          payload-mutation techniques. For a chosen attack class (SQLi, XSS,
          LFI, RCE) or a custom canary, the module sends a baseline request and
          then one request per evasion technique (random casing, URL/double-URL
          encoding, SQL inline/versioned comments, alternative whitespace, path
          obfuscation, null bytes, HTML entities, padding and more), and reports
          which mutations are BLOCKED and which PASS through.

          The goal is reconnaissance of a WAF's coverage during an authorized
          assessment, not exploitation: responses are observed, nothing on the
          target is executed by this module. Only run it against systems you are
          authorized to test.
        },
        'Author' => ['abyss68686', 'msf-waf-arsenal'],
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://owasp.org/www-community/Web_Application_Firewall'],
          ['URL', 'https://github.com/0xInfection/Awesome-WAF']
        ],
        'DefaultOptions' => { 'RPORT' => 443, 'SSL' => true },
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'SideEffects' => [IOC_IN_LOGS],
          'Reliability' => []
        }
      )
    )

    register_options(
      [
        Opt::RPORT(443),
        OptString.new('TARGETURI', [true, 'Base path to probe', '/']),
        OptString.new('PROBE_PARAM', [true, 'GET parameter used to carry the payload', 'q']),
        OptEnum.new('ATTACK', [true, 'Attack class whose canary is mutated', 'sqli', %w[sqli xss lfi rce custom]]),
        OptString.new('CANARY', [false, 'Custom canary payload (used when ATTACK=custom, or to override the built-in canary)']),
        OptString.new('TECHNIQUES', [true, 'Comma-separated technique ids, or "all"', 'all']),
        OptInt.new('PROBE_DELAY', [false, 'Milliseconds between requests', 150])
      ]
    )
  end

  def run_host(ip)
    canary = resolve_canary
    if canary.nil? || canary.empty?
      print_error('No canary payload: set CANARY when ATTACK=custom')
      return
    end

    techs = resolve_techniques
    if techs.empty?
      print_error("No valid techniques selected. Known: #{TECHNIQUES.join(', ')}")
      return
    end

    print_status("#{peer} - Probing WAF with canary: #{canary.inspect}")
    baseline = request_value(enc_query(canary))
    base_blocked = blocked?(baseline, nil)

    if baseline.nil?
      print_warning("#{peer} - Baseline request got no response (connection filtered). Results may be unreliable.")
    elsif base_blocked
      print_good("#{peer} - Baseline canary is BLOCKED (status #{baseline.code}). Testing which mutations slip through...")
    else
      print_status("#{peer} - Baseline canary is NOT blocked (status #{baseline.code}). The WAF may not cover this signature; PASS results are expected.")
    end

    results = []
    techs.each do |tech|
      sleep(datastore['PROBE_DELAY'] / 1000.0) if datastore['PROBE_DELAY'].to_i > 0
      wire = mutate(tech, canary)
      next if wire.nil?

      res = request_value(wire)
      is_blocked = blocked?(res, baseline)
      status = res.nil? ? 'no-resp' : res.code.to_s
      results << { tech: tech, blocked: is_blocked, status: status, len: (res && res.body ? res.body.length : 0) }
    end

    present(ip, canary, base_blocked, results)
  end

  # ---- canary / technique resolution ------------------------------------

  def resolve_canary
    return datastore['CANARY'] if datastore['ATTACK'] == 'custom'

    datastore['CANARY'].to_s.empty? ? CANARIES[datastore['ATTACK']] : datastore['CANARY']
  end

  def resolve_techniques
    sel = datastore['TECHNIQUES'].to_s.strip.downcase
    return TECHNIQUES.dup if sel == 'all' || sel.empty?

    sel.split(',').map(&:strip).select { |t| TECHNIQUES.include?(t) }
  end

  # ---- transport ---------------------------------------------------------

  # Send the payload as the raw query value, bypassing framework re-encoding
  # so each technique controls its own wire bytes exactly.
  def request_value(wire_value)
    uri = normalize_uri(target_uri.path)
    begin
      send_request_cgi(
        {
          'uri' => uri,
          'method' => 'GET',
          'encode_params' => false,
          'vars_get' => { datastore['PROBE_PARAM'] => wire_value }
        },
        10
      )
    rescue ::Rex::ConnectionError, ::Rex::ConnectionTimeout, ::Errno::ECONNRESET, ::EOFError
      nil
    end
  end

  def blocked?(res, baseline)
    return true if res.nil? # dropped/reset connection == blocked

    code = res.code
    return true if [401, 403, 406, 429, 501].include?(code)
    return true if code >= 500 && (baseline.nil? || baseline.code < 500)

    body = (res.body || '').to_s
    if body =~ /access denied|request (was )?rejected|has been blocked|not acceptable|mod_security|incident id|support id is|forbidden|security policy/i
      return true if baseline.nil? || baseline.code != code || baseline.body.to_s !~ /#{Regexp.escape(body[0, 40])}/
    end
    false
  end

  # ---- mutation engine ---------------------------------------------------

  def mutate(tech, payload)
    case tech
    when 'baseline'               then enc_query(payload)
    when 'case_random'            then enc_query(random_case(payload))
    when 'url_encode'             then enc_all(payload)
    when 'double_url_encode'      then enc_all(payload).gsub('%', '%25')
    when 'sql_inline_comment'     then enc_query(payload.gsub(/\s+/, '/**/'))
    when 'sql_versioned_comment'  then enc_query(versioned_comment(payload))
    when 'whitespace_alt'         then enc_query(payload.tr(' ', "\t"))
    when 'sql_comment_terminators' then enc_query(swap_terminator(payload))
    when 'xss_html_entities'      then enc_query(html_entities(payload))
    when 'xss_tag_breaking'       then enc_query(tag_break(payload))
    when 'null_byte'              then enc_query("#{payload}\x00")
    when 'path_dot_obfuscation'   then enc_query(payload.gsub('../', '....//'))
    when 'param_padding'          then enc_query(('A' * 6000) + payload)
    when 'best_fit_unicode'       then enc_query(best_fit(payload))
    end
  end

  def random_case(str)
    str.chars.map { |c| rand(2).zero? ? c.downcase : c.upcase }.join
  end

  def versioned_comment(str)
    str.gsub(/\b(select|union|or|and|where|from|sleep|benchmark)\b/i) { |m| "/*!50000#{m}*/" }
  end

  def swap_terminator(str)
    if str =~ /--\s/
      str.sub(/--\s.*$/, '#')
    else
      "#{str}#"
    end
  end

  def html_entities(str)
    str.gsub('<', '&#60;').gsub('>', '&#62;').gsub('"', '&#34;').gsub("'", '&#39;')
  end

  def tag_break(str)
    str.gsub(/<(\w+)/) { "<#{Regexp.last_match(1).chars.map { |c| rand(2).zero? ? c.upcase : c }.join}" }
       .gsub(' ', "/")
       .gsub('=', '=')
  end

  def best_fit(str)
    map = { "'" => "\uFF07", '"' => "\uFF02", '<' => "\uFF1C", '>' => "\uFF1E" }
    str.chars.map { |c| map[c] || c }.join
  end

  # ---- encoders ----------------------------------------------------------

  # Minimal query-value encoding: encode only bytes that would break query
  # parsing (space, % & + #), control bytes and non-ASCII. Keeps the payload
  # shape (quotes, <>, parentheses, operators) visible on the wire.
  def enc_query(str)
    str.to_s.b.each_byte.map do |b|
      if b < 0x21 || b > 0x7e || [0x25, 0x26, 0x2b, 0x23].include?(b)
        format('%%%02X', b)
      else
        b.chr
      end
    end.join
  end

  # Full percent-encoding of every byte outside the RFC3986 unreserved set.
  def enc_all(str)
    unreserved = /[A-Za-z0-9\-._~]/
    str.to_s.b.each_byte.map do |b|
      c = b.chr
      c =~ unreserved ? c : format('%%%02X', b)
    end.join
  end

  # ---- reporting ---------------------------------------------------------

  def present(ip, canary, base_blocked, results)
    tbl = Rex::Text::Table.new(
      'Header' => "WAF evasion probe (#{datastore['ATTACK']})",
      'Indent' => 2,
      'Columns' => ['Technique', 'Result', 'Status', 'Body']
    )

    passed = []
    results.each do |r|
      verdict = r[:blocked] ? 'BLOCKED' : 'PASS'
      passed << r[:tech] unless r[:blocked]
      tbl << [r[:tech], verdict, r[:status], r[:len].to_s]
    end

    print_line
    print_line(tbl.to_s)

    bypasses = passed - ['baseline']
    if base_blocked && !bypasses.empty?
      print_good("#{peer} - #{bypasses.length} technique(s) bypassed the WAF: #{bypasses.join(', ')}")
    elsif base_blocked
      print_status("#{peer} - No tested technique bypassed the WAF for this canary.")
    end

    report_note(
      host: ip, port: rport, proto: 'tcp', type: 'http.waf.bypass',
      data: {
        attack: datastore['ATTACK'],
        canary: canary,
        baseline_blocked: base_blocked,
        passed: passed,
        bypasses: bypasses
      },
      update: :unique_data
    )
  end
end
