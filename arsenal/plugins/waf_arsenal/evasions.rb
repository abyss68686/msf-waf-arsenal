# frozen_string_literal: true

require 'json'

module WafArsenal
  # Evasion technique catalog + payload mutation engine. Pure Ruby so it can be
  # unit-tested and used for offline payload previews (the `waf_mutate` command)
  # as well as inside modules.
  class Evasions
    DEFAULT_FILE = 'evasion_profiles.json'

    ORDER = %w[
      baseline case_random url_encode double_url_encode sql_inline_comment
      sql_versioned_comment whitespace_alt sql_comment_terminators
      xss_html_entities xss_tag_breaking null_byte path_dot_obfuscation
      param_padding best_fit_unicode
    ].freeze

    attr_reader :techniques, :canaries, :source

    def initialize(file = DEFAULT_FILE)
      @source = self.class.locate(file)
      data = self.class.read(@source)
      @techniques = data['techniques'] || []
      @canaries = data['canaries'] || {}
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
      list << File.expand_path(File.join(__dir__, '..', '..', 'data', 'waf_arsenal', file))
      list
    end

    def self.read(path)
      return {} unless path && File.file?(path)

      JSON.parse(File.read(path))
    rescue StandardError
      {}
    end

    def technique_ids
      ids = @techniques.map { |t| t['id'] }
      ids.empty? ? ORDER.dup : ids
    end

    # Produce the wire-ready query value for a technique.
    def mutate(tech, payload)
      case tech
      when 'baseline'                then enc_query(payload)
      when 'case_random'             then enc_query(random_case(payload))
      when 'url_encode'              then enc_all(payload)
      when 'double_url_encode'       then enc_all(payload).gsub('%', '%25')
      when 'sql_inline_comment'      then enc_query(payload.gsub(/\s+/, '/**/'))
      when 'sql_versioned_comment'   then enc_query(versioned_comment(payload))
      when 'whitespace_alt'          then enc_query(payload.tr(' ', "\t"))
      when 'sql_comment_terminators' then enc_query(swap_terminator(payload))
      when 'xss_html_entities'       then enc_query(html_entities(payload))
      when 'xss_tag_breaking'        then enc_query(tag_break(payload))
      when 'null_byte'               then enc_query("#{payload}\x00")
      when 'path_dot_obfuscation'    then enc_query(payload.gsub('../', '....//'))
      when 'param_padding'           then enc_query(('A' * 6000) + payload)
      when 'best_fit_unicode'        then enc_query(best_fit(payload))
      end
    end

    def random_case(str)
      str.chars.map { |c| rand(2).zero? ? c.downcase : c.upcase }.join
    end

    def versioned_comment(str)
      str.gsub(/\b(select|union|or|and|where|from|sleep|benchmark)\b/i) { |m| "/*!50000#{m}*/" }
    end

    def swap_terminator(str)
      str =~ /--\s/ ? str.sub(/--\s.*$/, '#') : "#{str}#"
    end

    def html_entities(str)
      str.gsub('<', '&#60;').gsub('>', '&#62;').gsub('"', '&#34;').gsub("'", '&#39;')
    end

    def tag_break(str)
      str.gsub(/<(\w+)/) { "<#{Regexp.last_match(1).chars.map { |c| rand(2).zero? ? c.upcase : c }.join}" }.tr(' ', '/')
    end

    def best_fit(str)
      map = { "'" => "\uFF07", '"' => "\uFF02", '<' => "\uFF1C", '>' => "\uFF1E" }
      str.chars.map { |c| map[c] || c }.join
    end

    def enc_query(str)
      str.to_s.b.each_byte.map do |b|
        if b < 0x21 || b > 0x7e || [0x25, 0x26, 0x2b, 0x23].include?(b)
          format('%%%02X', b)
        else
          b.chr
        end
      end.join
    end

    def enc_all(str)
      unreserved = /[A-Za-z0-9\-._~]/
      str.to_s.b.each_byte.map { |b| (c = b.chr) =~ unreserved ? c : format('%%%02X', b) }.join
    end
  end
end
