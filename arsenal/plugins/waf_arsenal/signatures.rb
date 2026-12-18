# frozen_string_literal: true

require 'json'

module WafArsenal
  # Loads and queries the WAF signature database. Pure Ruby (no Metasploit
  # dependency) so it can be unit-tested on its own; when running inside
  # msfconsole it also looks in the installed data directories.
  class Signatures
    DEFAULT_FILE = 'waf_signatures.json'

    attr_reader :wafs, :source

    def initialize(file = DEFAULT_FILE)
      @source = self.class.locate(file)
      @wafs = self.class.read(@source)
    end

    def self.locate(file = DEFAULT_FILE)
      candidates(file).find { |p| File.file?(p) }
    end

    def self.candidates(file = DEFAULT_FILE)
      list = []
      if defined?(Msf::Config)
        list << File.join(Msf::Config.config_directory, 'data', 'waf_arsenal', file)
        list << File.join(Msf::Config.data_directory, 'waf_arsenal', file)
      end
      # Repo-relative fallback: arsenal/plugins/waf_arsenal/ -> arsenal/data/waf_arsenal/
      list << File.expand_path(File.join(__dir__, '..', '..', 'data', 'waf_arsenal', file))
      list
    end

    def self.read(path)
      return [] unless path && File.file?(path)

      data = JSON.parse(File.read(path))
      data['wafs'].is_a?(Array) ? data['wafs'] : []
    rescue StandardError
      []
    end

    def count
      @wafs.length
    end

    def names
      @wafs.map { |w| w['name'] }
    end

    # Return WAF entries whose name/vendor/type contains the term.
    def search(term)
      re = /#{Regexp.escape(term)}/i
      @wafs.select do |w|
        [w['name'], w['vendor'], w['type']].compact.any? { |v| v =~ re }
      end
    end

    # Match a parsed HTTP response against the database.
    # headers: Hash of lowercased name => [values]; cookies: String; body: String.
    # Returns an array of { name:, vendor:, confidence:, evidence:[] }.
    def match(headers:, cookies: '', body: '', status: nil)
      results = []
      @wafs.each do |waf|
        hits = []
        Array(waf['headers']).each do |name_re, val_re|
          headers.each do |hname, values|
            next unless hname.to_s =~ /#{name_re}/i

            Array(values).each { |v| hits << "header #{hname}: #{v.to_s[0, 60]}" if v.to_s =~ /#{val_re}/i }
          end
        end
        Array(waf['cookies']).each { |c| hits << "cookie ~ #{c}" if cookies.to_s =~ /#{c}/i }
        Array(waf['body']).each { |b| hits << "body ~ #{b}" if body.to_s =~ /#{b}/i }

        next if hits.empty?

        strong = hits.any? { |h| h.start_with?('header', 'cookie') }
        results << { name: waf['name'], vendor: waf['vendor'],
                     confidence: strong ? :high : :medium, evidence: hits.uniq }
      end
      results
    end
  end
end
