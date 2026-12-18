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

  # Response headers that indicate the request is still going through a
  # CDN/WAF edge rather than hitting the origin directly.
  EDGE_HEADERS = %w[
    cf-ray x-amz-cf-id x-sucuri-id x-iinfo x-cdn server-timing
    x-akamai-transformed x-azure-ref x-msedge-ref x-served-by fastly-debug-digest
  ].freeze

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'HTTP Origin Server Finder (behind WAF/CDN)',
        'Description' => %q{
          Helps locate the real origin web server hidden behind a WAF/CDN during
          an authorized assessment. Given a set of candidate IP addresses
          (RHOSTS) and the protected hostname (VHOST), the module connects
          directly to each candidate, sends the protected Host header, and checks
          whether the candidate serves the same application WITHOUT the CDN/WAF
          edge headers. A candidate that returns the expected content (optionally
          matched by MATCH_STRING) and shows no edge markers is flagged as a
          likely origin, which typically means the origin is reachable directly
          and the WAF can be bypassed by connecting to it.

          Feed RHOSTS from passive sources (historical DNS, certificate
          transparency, SPF records, Shodan/Censys, etc.). Only test hosts you
          are authorized to assess.
        },
        'Author' => ['abyss68686', 'msf-waf-arsenal'],
        'License' => MSF_LICENSE,
        'References' => [
          ['URL', 'https://github.com/christophetd/CloudFlair'],
          ['URL', 'https://owasp.org/www-community/Web_Application_Firewall']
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
        OptString.new('TARGETURI', [true, 'Path to request on each candidate', '/']),
        OptString.new('MATCH_STRING', [false, 'Unique string expected in the origin response body (strongly recommended; e.g. a page title or asset hash)']),
        OptInt.new('MATCH_CODE', [false, 'HTTP status code expected from the origin', 200])
      ]
    )

    deregister_options('DOMAIN')
  end

  def run_host(ip)
    unless datastore['VHOST'].to_s.length > 0
      print_error('Set VHOST to the protected hostname (sent as the Host header to each candidate)')
      return
    end

    begin
      res = send_request_cgi(
        {
          'uri' => normalize_uri(target_uri.path),
          'method' => 'GET',
          'vhost' => datastore['VHOST']
        },
        10
      )
    rescue ::Rex::ConnectionError, ::Rex::ConnectionTimeout, ::OpenSSL::SSL::SSLError => e
      vprint_status("#{ip}:#{rport} - not reachable (#{e.class})")
      return
    end

    if res.nil?
      vprint_status("#{ip}:#{rport} - no response")
      return
    end

    edges = present_edge_headers(res)
    body = (res.body || '').to_s

    code_ok = res.code == datastore['MATCH_CODE']
    str_ok = datastore['MATCH_STRING'].to_s.empty? || body.include?(datastore['MATCH_STRING'])
    no_edge = edges.empty?

    if code_ok && str_ok && no_edge
      print_good("#{ip}:#{rport} - LIKELY ORIGIN for #{datastore['VHOST']} (status #{res.code}, no edge headers)")
      report_origin(ip, res, :likely, edges)
    elsif code_ok && str_ok && !no_edge
      print_status("#{ip}:#{rport} - serves the app but still behind an edge (#{edges.join(', ')})")
      report_origin(ip, res, :fronted, edges)
    elsif code_ok && !datastore['MATCH_STRING'].to_s.empty? && !str_ok
      vprint_status("#{ip}:#{rport} - status #{res.code} but MATCH_STRING absent (different app/default page)")
    else
      vprint_status("#{ip}:#{rport} - status #{res.code}, not a match")
    end
  end

  def present_edge_headers(res)
    present = []
    (res.headers || {}).each_key do |h|
      present << h.to_s.downcase if EDGE_HEADERS.include?(h.to_s.downcase)
    end
    present.uniq
  end

  def report_origin(ip, res, verdict, edges)
    report_note(
      host: ip, port: rport, proto: 'tcp', type: 'http.waf.origin',
      data: {
        vhost: datastore['VHOST'],
        verdict: verdict.to_s,
        status: res.code,
        server: (res.headers || {})['Server'],
        edge_headers: edges
      },
      update: :unique_data
    )
    return unless verdict == :likely

    report_service(host: ip, port: rport, proto: 'tcp', name: (ssl ? 'https' : 'http'),
                   info: "Possible direct origin for #{datastore['VHOST']} (WAF/CDN bypass)")
  end
end
