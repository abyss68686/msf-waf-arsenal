# frozen_string_literal: true

#
# WAF Arsenal - Metasploit console plugin
# Part of msf-waf-arsenal (https://github.com/abyss68686/msf-waf-arsenal)
#
# Load inside msfconsole with:   load waf_arsenal
# Then run:                      waf_help
#

require 'uri'

lib = File.join(File.dirname(__FILE__), 'waf_arsenal')
require File.join(lib, 'version')
require File.join(lib, 'signatures')
require File.join(lib, 'evasions')

module Msf
  class Plugin::WafArsenal < Msf::Plugin
    # ------------------------------------------------------------------
    # Console command dispatcher
    # ------------------------------------------------------------------
    class WafArsenalDispatcher
      include Msf::Ui::Console::CommandDispatcher

      MOD_DETECT = 'auxiliary/scanner/http/waf_detect'
      MOD_BYPASS = 'auxiliary/scanner/http/waf_bypass_probe'
      MOD_ORIGIN = 'auxiliary/scanner/http/waf_origin_finder'

      def name
        'WAF Arsenal'
      end

      def commands
        {
          'waf_help'       => 'Show WAF Arsenal help',
          'waf_detect'     => 'Fingerprint the WAF/CDN in front of a URL',
          'waf_bypass'     => 'Probe which evasion techniques a WAF blocks for a URL',
          'waf_origin'     => 'Hunt for the origin server behind a WAF/CDN',
          'waf_list'       => 'List the WAF products in the signature database',
          'waf_techniques' => 'List the evasion techniques in the catalog',
          'waf_mutate'     => 'Preview how each technique mutates a payload (offline)',
          'waf_search'     => 'Search installed arsenal modules by keyword',
          'waf_status'     => 'Show what the arsenal has installed/loaded'
        }
      end

      # ---- help --------------------------------------------------------

      def cmd_waf_help(*_args)
        print_line "WAF Arsenal v#{WafArsenal::VERSION}"
        print_line '=' * 60
        print_line 'Recon & assessment helpers for Web Application Firewalls.'
        print_line
        commands.each { |c, d| print_line format('  %-16s %s', c, d) }
        print_line
        print_line 'Examples:'
        print_line '  waf_detect   https://target.example.com/'
        print_line '  waf_bypass   https://target.example.com/search sqli'
        print_line '  waf_origin   https://target.example.com/  198.51.100.0/24'
        print_line '  waf_mutate   "\' OR 1=1-- -"'
        print_line '  waf_list     cloud'
        print_line
        print_line 'Only test systems you are authorized to assess.'
      end

      # ---- detect / bypass / origin (module wrappers) ------------------

      def cmd_waf_detect(*args)
        if args.empty?
          print_error('Usage: waf_detect <url|host> [TARGETURI]')
          return
        end
        t = parse_target(args[0])
        return unless t

        run_module(MOD_DETECT, {
                     'RHOSTS' => t[:host], 'RPORT' => t[:port], 'SSL' => t[:ssl],
                     'TARGETURI' => (args[1] || t[:path])
                   })
      end

      def cmd_waf_bypass(*args)
        if args.empty?
          print_error('Usage: waf_bypass <url|host> [sqli|xss|lfi|rce] [TECHNIQUES]')
          return
        end
        t = parse_target(args[0])
        return unless t

        opts = {
          'RHOSTS' => t[:host], 'RPORT' => t[:port], 'SSL' => t[:ssl],
          'TARGETURI' => t[:path]
        }
        opts['ATTACK'] = args[1] if args[1]
        opts['TECHNIQUES'] = args[2] if args[2]
        run_module(MOD_BYPASS, opts)
      end

      def cmd_waf_origin(*args)
        if args.length < 2
          print_error('Usage: waf_origin <url|host> <candidate-RHOSTS> [MATCH_STRING]')
          print_error('  e.g. waf_origin https://site.example/ 198.51.100.0/24 "Welcome to Site"')
          return
        end
        t = parse_target(args[0])
        return unless t

        opts = {
          'RHOSTS' => args[1], 'RPORT' => t[:port], 'SSL' => t[:ssl],
          'TARGETURI' => t[:path], 'VHOST' => t[:host]
        }
        opts['MATCH_STRING'] = args[2] if args[2]
        run_module(MOD_ORIGIN, opts)
      end

      # ---- data views --------------------------------------------------

      def cmd_waf_list(*args)
        sig = WafArsenal::Signatures.new
        if sig.count.zero?
          print_error('Signature database not found. Run the installer, or load from a repo checkout.')
          return
        end
        wafs = args.empty? ? sig.wafs : sig.search(args[0])
        tbl = Rex::Text::Table.new(
          'Header' => "WAF signatures (#{wafs.length}/#{sig.count})",
          'Indent' => 2,
          'Columns' => %w[Name Vendor Type Block-Status]
        )
        wafs.each do |w|
          tbl << [w['name'], w['vendor'], w['type'], Array(w['block_status']).join(',')]
        end
        print_line
        print_line tbl.to_s
        print_line "Source: #{sig.source}" if sig.source
      end

      def cmd_waf_techniques(*_args)
        ev = WafArsenal::Evasions.new
        if ev.techniques.empty?
          print_error('Evasion catalog not found. Run the installer.')
          return
        end
        tbl = Rex::Text::Table.new(
          'Header' => "Evasion techniques (#{ev.techniques.length})",
          'Indent' => 2,
          'Columns' => %w[Id Category Targets Description]
        )
        ev.techniques.each do |t|
          tbl << [t['id'], t['category'], Array(t['targets']).join('/'), truncate(t['description'], 70)]
        end
        print_line
        print_line tbl.to_s
      end

      def cmd_waf_mutate(*args)
        if args.empty?
          print_error('Usage: waf_mutate "<payload>"')
          return
        end
        payload = args.join(' ')
        ev = WafArsenal::Evasions.new
        tbl = Rex::Text::Table.new(
          'Header' => 'Payload mutations (PROBE_PARAM value, wire-ready)',
          'Indent' => 2,
          'Columns' => %w[Technique Mutation]
        )
        ev.technique_ids.each do |tid|
          m = ev.mutate(tid, payload)
          tbl << [tid, m.nil? ? '(n/a)' : m] unless m.nil?
        end
        print_line
        print_line tbl.to_s
      end

      def cmd_waf_search(*args)
        term = args[0] || 'waf'
        re = /#{Regexp.escape(term)}/i
        tbl = Rex::Text::Table.new(
          'Header' => "Installed arsenal modules matching '#{term}'",
          'Indent' => 2,
          'Columns' => %w[Type Module]
        )
        count = 0
        module_sets.each do |type, set|
          next unless set

          set.keys.sort.each do |ref|
            full = "#{type}/#{ref}"
            next unless full =~ re

            tbl << [type, full]
            count += 1
          end
        end
        print_line
        if count.zero?
          print_status("No installed modules match '#{term}'. Is the arsenal installed and msfconsole reloaded?")
        else
          print_line tbl.to_s
        end
      end

      def cmd_waf_status(*_args)
        print_line "WAF Arsenal v#{WafArsenal::VERSION}"
        sig = WafArsenal::Signatures.new
        ev = WafArsenal::Evasions.new
        print_line format('  Signature DB : %s (%d WAFs)', sig.source || 'NOT FOUND', sig.count)
        print_line format('  Evasion DB   : %s (%d techniques)', ev.source || 'NOT FOUND', ev.techniques.length)

        counts = Hash.new(0)
        module_sets.each do |type, set|
          next unless set

          set.keys.each do |ref|
            full = "#{type}/#{ref}"
            counts[:waf] += 1 if full =~ %r{/waf_}
            counts[:mad] += 1 if full =~ /mad_metasploit/
            counts[:collection] += 1 if full =~ %r{/collection/}
            counts[:archive] += 1 if full =~ %r{/mad_archive/}
          end
        end
        print_line format('  Loaded modules: waf=%d  mad_metasploit=%d  collection=%d  mad_archive=%d',
                          counts[:waf], counts[:mad], counts[:collection], counts[:archive])
        print_line
        print_line '  Tip: if counts look low, run `reload_all` after installing.'
      end

      # ---- helpers -----------------------------------------------------

      private

      def module_sets
        {
          'auxiliary' => framework.auxiliary,
          'exploit' => framework.exploits,
          'post' => framework.post
        }
      end

      def truncate(str, len)
        s = str.to_s
        s.length > len ? "#{s[0, len - 1]}\u2026" : s
      end

      # Accept a full URL, host, host:port, or scheme://host.
      def parse_target(str)
        str = "https://#{str}" unless str =~ %r{^\w+://}
        uri = URI.parse(str)
        ssl = (uri.scheme == 'https')
        port = uri.port || (ssl ? 443 : 80)
        path = (uri.path.nil? || uri.path.empty?) ? '/' : uri.path
        { host: uri.host, port: port, ssl: ssl, path: path }
      rescue URI::InvalidURIError => e
        print_error("Could not parse target '#{str}': #{e.message}")
        nil
      end

      def run_module(refname, opts)
        mod = framework.modules.create(refname)
        if mod.nil?
          print_error("Module '#{refname}' is not installed.")
          print_error('Run the arsenal installer and then `reload_all` in msfconsole.')
          return
        end
        opts.each { |k, v| mod.datastore[k] = v unless v.nil? }
        print_status("Running #{refname} against #{opts['RHOSTS']} ...")
        begin
          mod.run_simple(
            'LocalInput' => driver.input,
            'LocalOutput' => driver.output,
            'RunAsJob' => false
          )
        rescue StandardError => e
          print_error("#{refname} failed: #{e.class} - #{e.message}")
        end
      end
    end

    # ------------------------------------------------------------------
    # Plugin lifecycle
    # ------------------------------------------------------------------
    def initialize(framework, opts)
      super
      add_console_dispatcher(WafArsenalDispatcher)
      print_status("WAF Arsenal v#{WafArsenal::VERSION} loaded. Type waf_help for commands.")
    end

    def cleanup
      remove_console_dispatcher('WAF Arsenal')
    end

    def name
      'waf_arsenal'
    end

    def desc
      'WAF detection, evasion probing and origin discovery helpers'
    end
  end
end
