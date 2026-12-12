<?php
/**
 * WHOIS-PHP 查询 API
 *
 * @author 皪澄_Tiking (GitHub: Tiking-owo)
 * @license MIT License
 * @copyright (c) 2026 Tiking-owo
 *
 * Full license text is available in the LICENSE file in the root directory.
 */

// 关闭 HTML 错误提示，只输出纯 JSON
ini_set('display_errors', 0); 
error_reporting(E_ALL);

// ==================[ CORS 跨域配置 ]==================
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Methods: GET, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With");

if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    header("HTTP/1.1 200 OK");
    exit;
}
// =====================================================

header('Content-Type: application/json; charset=utf-8');

// ==================[ 核心配置：缓存与速率限制 ]==================
define('CACHE_DIR', sys_get_temp_dir() . '/whois_cache/'); // 缓存目录
define('LIMIT_DIR', sys_get_temp_dir() . '/whois_limit/'); // 限流目录
define('CACHE_TIME', 300);                                 // 缓存时间 (秒)
define('LIMIT_TIME', 2);                                   // 访问频率限制 (秒)
define('TRUST_PROXY_HEADERS', false);                      // 若部署在 CDN/反向代理后且已屏蔽直连，可改为 true

// 自动初始化必要的本地存储目录
if (!is_dir(CACHE_DIR)) @mkdir(CACHE_DIR, 0755, true);
if (!is_dir(LIMIT_DIR)) @mkdir(LIMIT_DIR, 0755, true);

// 获取客户端精准 IP
function get_client_ip() {
    if (TRUST_PROXY_HEADERS) {
        $candidates = [];
        if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $candidates[] = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'])[0]);
        }
        if (!empty($_SERVER['HTTP_CLIENT_IP'])) {
            $candidates[] = trim($_SERVER['HTTP_CLIENT_IP']);
        }
        foreach ($candidates as $candidate) {
            if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                return $candidate;
            }
        }
    }

    $remote = isset($_SERVER['REMOTE_ADDR']) ? trim($_SERVER['REMOTE_ADDR']) : '';
    return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '127.0.0.1';
}

$now_time = time();
// ===============================================================

// 2. 获取并净化参数
$domain = isset($_GET['domain']) ? trim($_GET['domain']) : '';
$show_raw = isset($_GET['raw']) ? intval($_GET['raw']) : 1;

// 参数为空时的智能分流拦截
if (empty($domain)) {
    $accept = isset($_SERVER['HTTP_ACCEPT']) ? $_SERVER['HTTP_ACCEPT'] : '';
    if (strpos($accept, 'application/json') !== false) {
        http_response_code(400);
        echo json_encode([
            'status' => 0,
            'error' => 'Domain parameter is required.'
        ], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        exit;
    } 
    header("Location: https://whois.tiking.top/docs", true, 302);
    exit;
}

// 3. 解析域名与格式校验（支持国际化域名转 Punycode）
$domain = strtolower(trim($domain, ". \t\n\r\0\x0B"));
if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7e]/', $domain)) {
    $ascii_domain = idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
    if ($ascii_domain !== false) {
        $domain = $ascii_domain;
    }
}
$parts = explode('.', $domain);
if (count($parts) < 2 || !filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
    http_response_code(400);
    echo json_encode([
        'status' => 0,
        'error' => 'Invalid domain format.'
    ], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}
$suffix = end($parts); 

// ==================[ 核心配置：读取本地数据缓存 ]==================
$domain_hash = md5($domain . '_raw_' . ($show_raw ? 1 : 0));
$cache_file = CACHE_DIR . $domain_hash;

if (file_exists($cache_file) && ($now_time - filemtime($cache_file)) < CACHE_TIME) {
    $cached_data = @file_get_contents($cache_file);
    if ($cached_data) {
        // 命中缓存直接返回，不消耗上游查询配额
        echo $cached_data;
        exit;
    }
}
// ===============================================================

// ==================[ 实施 Rate Limit 速率限制（仅限未命中缓存的回源查询） ]==================
$client_ip = get_client_ip();
$ip_hash = md5($client_ip);
$limit_file = LIMIT_DIR . $ip_hash;

if (file_exists($limit_file)) {
    $last_time = intval(@file_get_contents($limit_file));
    if (($now_time - $last_time) < LIMIT_TIME) {
        http_response_code(429); // 返回 429 状态码
        echo json_encode([
            'status' => 0,
            'error' => 'Too many requests. Please query again after ' . LIMIT_TIME . ' seconds.'
        ], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
        exit;
    }
}
@file_put_contents($limit_file, $now_time, LOCK_EX); // 更新当前 IP 的最后访问时间
// =========================================================================================

// 4. 获取 WHOIS 服务器地址，优先 43 端口 WHOIS，无 WHOIS 或连接失败时自动回退 RDAP（覆盖 .dev / .google 等）
$whois_server = get_whois_server($suffix);
$raw_data = "";
$parsed_info = null;
$rdap_available = null;

if (!empty($whois_server)) {
    $raw_data = query_whois_socket($whois_server, $domain);
}

if (empty($whois_server) || !$raw_data || strpos($raw_data, 'Error:') === 0) {
    $rdap_url = get_rdap_server($suffix);
    if (!empty($rdap_url)) {
        $rdap_res = query_rdap_domain($rdap_url, $domain);
        if ($rdap_res['ok']) {
            $whois_server = parse_url($rdap_url, PHP_URL_HOST) ?: $rdap_url;
            $raw_data = $rdap_res['raw'];
            $parsed_info = $rdap_res['parsed'];
            $rdap_available = $rdap_res['is_available'];
        }
    }
}

// 若 RDAP 也未覆盖且前面未拿到 WHOIS 服务器，兜底尝试 whois.nic.<suffix>
if ($parsed_info === null && empty($whois_server)) {
    $whois_server = "whois.nic." . $suffix;
    $raw_data = query_whois_socket($whois_server, $domain);
}

if ($parsed_info === null && (!$raw_data || strpos($raw_data, 'Error:') === 0)) {
    http_response_code(502);
    echo json_encode([
        'status' => 0,
        'error' => 'Failed to connect to WHOIS/RDAP server for .' . $suffix
    ], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

// 6. 解析原始数据（若非 RDAP 结果则走文本正则解析）
if ($parsed_info === null) {
    $parsed_info = parse_whois_text($raw_data, $suffix);
}

// 7. 计算生命周期与状态判定
$creation_days = 0;
$valid_days = 0;
$is_expire = 0;
$is_available = ($rdap_available !== null) ? $rdap_available : 1;

$current_date = new DateTime();

if (!empty($parsed_info['creation_time']) && !empty($parsed_info['expiration_time'])) {
    $is_available = 0; 
    try {
        $create_date = new DateTime($parsed_info['creation_time']);
        $expire_date = new DateTime($parsed_info['expiration_time']);
        
        $creation_days = $create_date->diff($current_date)->days;
        
        if ($current_date > $expire_date) {
            $is_expire = 1;
            $valid_days = 0; 
        } else {
            $is_expire = 0;
            $valid_days = $current_date->diff($expire_date)->days;
        }
    } catch (Exception $e) {
        // 时间解析异常兜底
    }
} else {
    if ($rdap_available !== null) {
        $is_available = $rdap_available;
    } elseif (!empty($parsed_info['name_server']) || !empty($parsed_info['expiration_time']) || !empty($parsed_info['creation_time']) || !empty($parsed_info['registrar_name'])) {
        // 只要提取到了 NS、时间或注册商等有效注册信息，说明域名已注册，避免被免责声明中的 "free/available" 误判
        $is_available = 0;
    } elseif (preg_implode_check([
        'no match', 'not found', 'no found', 'status: free', 'status: available',
        'no entries found', 'no data found', 'not registered',
        'no object found', 'domain not found', 'the queried object does not exist'
    ], $raw_data)) {
        $is_available = 1;
    } else {
        $is_available = 0; 
    }
}

$domain_status = $parsed_info['domain_status'];
if (empty($domain_status)) {
    $domain_status = $is_available ? [] : ["ok"];
}

// ==================[ 构建标准嵌套 JSON 响应体 ]==================
$data_payload = [
    'domain'        => $domain,
    'domain_suffix' => $suffix,
    'is_available'  => $is_available,
];
if ($show_raw) {
    $data_payload['raw'] = $raw_data;
}
$data_payload['info'] = [
    'registrar_name'   => $parsed_info['registrar_name'],
    'registrant_name'  => $parsed_info['registrant_name'],
    'registrant_email' => $parsed_info['registrant_email'],
    'whois_server'     => $whois_server,
    'creation_time'    => $parsed_info['creation_time'],
    'expiration_time'  => $parsed_info['expiration_time'],
    'creation_days'    => $creation_days,
    'valid_days'       => $valid_days,
    'is_expire'        => $is_expire,
    'domain_status'    => $domain_status,
    'name_server'      => $parsed_info['name_server']
];

$response = [
    'status' => 1,
    'data'   => $data_payload
];

$output_json = json_encode($response, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);

// 将成功获取的纯数据写入本地高速缓存文件
@file_put_contents($cache_file, $output_json, LOCK_EX);

echo $output_json;
exit;


/**
 * 辅助函数：根据后缀路由 WHOIS 服务器
 */
function get_whois_server($suffix) {
    $common_servers = [
        'com'   => 'whois.verisign-grs.com',
        'net'   => 'whois.verisign-grs.com',
        'org'   => 'whois.pir.org',
        'info'  => 'whois.afilias.net',
        'biz'   => 'whois.nic.biz',
        'cc'    => 'whois.nic.cc',
        'cn'    => 'whois.cnnic.cn',
        'hk'    => 'whois.hkirc.hk',
        'tw'    => 'whois.twnic.net.tw',
        'ru'    => 'whois.tcinet.ru',
        'su'    => 'whois.tcinet.ru',
        'top'   => 'whois.nic.top',
        'xyz'   => 'whois.nic.xyz',
        'io'    => 'whois.nic.io',
        'ai'    => 'whois.nic.ai',
        'me'    => 'whois.nic.me',
        'tv'    => 'whois.nic.tv',
        'co'    => 'whois.registry.co',
        'uk'    => 'whois.nic.uk',
        'de'    => 'whois.denic.de',
        'jp'    => 'whois.jprs.jp',
        'kr'    => 'whois.kr',
        'fr'    => 'whois.nic.fr',
        'au'    => 'whois.auda.org.au',
        'ca'    => 'whois.cira.ca',
        'nl'    => 'whois.domain-registry.nl',
        'eu'    => 'whois.eu',
        'sg'    => 'whois.sgnic.sg',
        'vip'   => 'whois.nic.vip',
        'club'  => 'whois.nic.club',
        'shop'  => 'whois.nic.shop',
        'site'  => 'whois.nic.site',
        'online'=> 'whois.nic.online',
        'tech'  => 'whois.nic.tech',
        'store' => 'whois.nic.store',
        'cloud' => 'whois.nic.cloud',
        'icu'   => 'whois.nic.icu',
        'fun'   => 'whois.nic.fun',
        'pro'   => 'whois.nic.pro',
        'live'  => 'whois.nic.live',
        'wiki'  => 'whois.nic.wiki',
        'blog'  => 'whois.nic.blog',
        'art'   => 'whois.nic.art',
        'moe'   => 'whois.nic.moe',
        'gg'    => 'whois.gg',
        'la'    => 'whois.nic.la',
        'sh'    => 'whois.nic.sh',
        'ac'    => 'whois.nic.ac'
    ];
    
    if (isset($common_servers[$suffix])) {
        return $common_servers[$suffix];
    }

    // 缓存 IANA 路由结果（24 小时），避免重复查询 whois.iana.org 导致抖动或超时
    $iana_cache_file = CACHE_DIR . 'iana_' . md5($suffix);
    if (file_exists($iana_cache_file) && (time() - filemtime($iana_cache_file)) < 86400) {
        $cached_server = trim((string) @file_get_contents($iana_cache_file));
        if ($cached_server === 'NONE') {
            return '';
        }
        if (!empty($cached_server) && strpos($cached_server, ':') === false) {
            return $cached_server;
        }
    }
    
    $iana_raw = query_whois_socket('whois.iana.org', $suffix);
    if ($iana_raw && strpos($iana_raw, 'Error:') !== 0) {
        // 仅匹配同一行的水平空白，避免 whois: 为空时跨行误匹配成下一行的 status:
        if (preg_match('/^whois:[ \t]+([^\s]+)/im', $iana_raw, $matches)) {
            $server = trim($matches[1]);
            @file_put_contents($iana_cache_file, $server, LOCK_EX);
            return $server;
        }
        // IANA 明确无 43 端口 WHOIS 服务器（如 .dev / .google 等纯 RDAP 域）
        @file_put_contents($iana_cache_file, 'NONE', LOCK_EX);
        return '';
    }
    
    return '';
}

/**
 * 辅助函数：通过 HTTP GET 请求获取 JSON/文本
 */
function http_get_request($url) {
    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_HTTPHEADER     => [
                'Accept: application/rdap+json, application/json',
                'User-Agent: Whois-PHP-API/1.0'
            ]
        ]);
        $body = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($body === false && !empty($err)) {
            return ['code' => 0, 'body' => ''];
        }
        return ['code' => $code, 'body' => (string) $body];
    }

    $ctx = stream_context_create([
        'http' => [
            'method'        => 'GET',
            'timeout'       => 8,
            'ignore_errors' => true,
            'header'        => "Accept: application/rdap+json, application/json\r\nUser-Agent: Whois-PHP-API/1.0\r\n"
        ]
    ]);
    $body = @file_get_contents($url, false, $ctx);
    $code = 0;
    if (isset($http_response_header[0]) && preg_match('/HTTP\/\S+\s+(\d{3})/', $http_response_header[0], $m)) {
        $code = (int) $m[1];
    }
    return ['code' => $code, 'body' => $body !== false ? $body : ''];
}

/**
 * 辅助函数：从 IANA RDAP 引导表获取后缀对应的 RDAP 接口地址
 */
function get_rdap_server($suffix) {
    $bootstrap_file = CACHE_DIR . 'iana_rdap_dns.json';
    $json_raw = '';

    if (file_exists($bootstrap_file) && (time() - filemtime($bootstrap_file)) < 86400) {
        $json_raw = (string) @file_get_contents($bootstrap_file);
    }

    if (empty($json_raw)) {
        $res = http_get_request('https://data.iana.org/rdap/dns.json');
        if ($res['code'] === 200 && !empty($res['body'])) {
            $json_raw = $res['body'];
            @file_put_contents($bootstrap_file, $json_raw, LOCK_EX);
        } elseif (file_exists($bootstrap_file)) {
            $json_raw = (string) @file_get_contents($bootstrap_file);
        }
    }

    if (empty($json_raw)) {
        return '';
    }

    $data = json_decode($json_raw, true);
    if (!is_array($data) || empty($data['services'])) {
        return '';
    }

    foreach ($data['services'] as $service) {
        if (!empty($service[0]) && !empty($service[1]) && in_array($suffix, $service[0], true)) {
            return rtrim($service[1][0], '/') . '/';
        }
    }

    return '';
}

/**
 * 辅助函数：查询并解析 RDAP 接口返回的域名信息
 */
function query_rdap_domain($rdap_base, $domain) {
    $url = rtrim($rdap_base, '/') . '/domain/' . rawurlencode($domain);
    $res = http_get_request($url);

    if ($res['code'] === 404) {
        return [
            'ok'           => true,
            'is_available' => 1,
            'raw'          => $res['body'] ?: 'Not Found (RDAP 404)',
            'parsed'       => [
                'registrar_name'   => '',
                'creation_time'    => '',
                'expiration_time'  => '',
                'domain_status'    => [],
                'name_server'      => [],
                'registrant_name'  => '',
                'registrant_email' => ''
            ]
        ];
    }

    if ($res['code'] !== 200 || empty($res['body'])) {
        return ['ok' => false];
    }

    $json = json_decode($res['body'], true);
    if (!is_array($json)) {
        return ['ok' => false];
    }

    $creation_time = '';
    $expiration_time = '';
    if (!empty($json['events']) && is_array($json['events'])) {
        foreach ($json['events'] as $event) {
            $action = strtolower($event['eventAction'] ?? '');
            $date = $event['eventDate'] ?? '';
            if ($action === 'registration' && empty($creation_time)) {
                $creation_time = parse_whois_date($date);
            } elseif ($action === 'expiration' && empty($expiration_time)) {
                $expiration_time = parse_whois_date($date);
            }
        }
    }

    $domain_status = [];
    if (!empty($json['status']) && is_array($json['status'])) {
        foreach ($json['status'] as $st) {
            if (!is_string($st) || trim($st) === '') continue;
            // 将 RDAP 空格分隔状态（如 "client transfer prohibited"）转为标准驼峰格式
            $parts = preg_split('/\s+/', trim($st));
            $camel = strtolower(array_shift($parts));
            foreach ($parts as $p) {
                $camel .= ucfirst(strtolower($p));
            }
            $domain_status[] = $camel;
        }
        $domain_status = array_values(array_unique($domain_status));
    }

    $name_server = [];
    if (!empty($json['nameservers']) && is_array($json['nameservers'])) {
        foreach ($json['nameservers'] as $ns) {
            if (!empty($ns['ldhName'])) {
                $name_server[] = strtolower(rtrim(trim($ns['ldhName']), '.'));
            }
        }
        $name_server = array_values(array_unique(array_filter($name_server)));
    }

    $registrar_name = '';
    $registrant_name = '';
    $registrant_email = '';
    if (!empty($json['entities']) && is_array($json['entities'])) {
        foreach ($json['entities'] as $entity) {
            $roles = $entity['roles'] ?? [];
            $vcard = $entity['vcardArray'][1] ?? [];
            $fn = '';
            $email = '';
            if (is_array($vcard)) {
                foreach ($vcard as $prop) {
                    if (!is_array($prop) || count($prop) < 4) continue;
                    if ($prop[0] === 'fn' && is_string($prop[3])) {
                        $fn = trim($prop[3]);
                    } elseif ($prop[0] === 'email' && is_string($prop[3])) {
                        $email = trim($prop[3]);
                    }
                }
            }
            if (in_array('registrar', $roles, true) && empty($registrar_name) && !empty($fn)) {
                $registrar_name = $fn;
            }
            if (in_array('registrant', $roles, true)) {
                if (empty($registrant_name) && !empty($fn)) $registrant_name = $fn;
                if (empty($registrant_email) && !empty($email)) $registrant_email = $email;
            }
        }
    }

    if (preg_implode_check(['REDACTED', 'Privacy', 'WhoisGuard', 'SuperPrivacy', 'Protected', 'grs-whois', 'Private Person'], $registrant_name)) {
        $registrant_name = '';
    }
    if (preg_implode_check(['redacted', 'privacy', 'whoisguard', 'anonym'], $registrant_email)) {
        $registrant_email = '';
    }

    return [
        'ok'           => true,
        'is_available' => 0,
        'raw'          => json_encode($json, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT),
        'parsed'       => [
            'registrar_name'   => $registrar_name,
            'creation_time'    => $creation_time,
            'expiration_time'  => $expiration_time,
            'domain_status'    => $domain_status,
            'name_server'      => $name_server,
            'registrant_name'  => $registrant_name,
            'registrant_email' => $registrant_email
        ]
    ];
}

/**
 * 辅助函数：通过 Socket 查询原生 WHOIS 文本（优先 IPv4，支持失败重试 1 次）
 */
function query_whois_socket($server, $query, $retries = 1) {
    // 优先解析 IPv4，避免无 IPv6 出网环境的服务器首次连接卡在 IPv6 超时
    $resolved = @gethostbyname($server);
    $target = ($resolved && $resolved !== $server) ? $resolved : $server;

    $last_error = "Error: Unknown error";
    for ($attempt = 0; $attempt <= $retries; $attempt++) {
        if ($attempt > 0) {
            usleep(200000); // 重试前等待 200ms
        }

        $fp = @fsockopen($target, 43, $errno, $errstr, 5);
        if (!$fp) {
            $last_error = "Error: $errstr ($errno)";
            continue;
        }

        stream_set_timeout($fp, 5);

        if ($server === 'whois.verisign-grs.com') {
            $send_query = "=" . $query;
        } elseif ($server === 'whois.jprs.jp') {
            $send_query = $query . "/e";
        } elseif ($server === 'whois.denic.de') {
            $send_query = "-T dn,ace " . $query;
        } else {
            $send_query = $query;
        }
        fwrite($fp, $send_query . "\r\n");

        $out = "";
        $timed_out = false;
        while (!feof($fp)) {
            $chunk = fgets($fp, 4096);
            $info = stream_get_meta_data($fp);
            if ($info['timed_out']) {
                $timed_out = true;
                break;
            }
            if ($chunk === false) {
                break;
            }
            $out .= $chunk;
        }
        fclose($fp);

        if ($timed_out) {
            $last_error = "Error: Connection timed out";
            continue;
        }

        if (!empty($out)) {
            return $out;
        }
        $last_error = "Error: Empty response";
    }

    return $last_error;
}

function match_field($patterns, $text) {
    foreach ($patterns as $pattern) {
        if (preg_match($pattern, $text, $matches)) {
            if (isset($matches[1])) {
                return trim($matches[1]);
            }
        }
    }
    return "";
}

function match_field_multi($patterns, $text) {
    foreach ($patterns as $pattern) {
        if (preg_match_all($pattern, $text, $matches)) {
            if (!empty($matches[1])) {
                return array_map('trim', $matches[1]);
            }
        }
    }
    return [];
}

function preg_implode_check($keywords, $text) {
    foreach ($keywords as $word) {
        if (stripos($text, $word) !== false) return true;
    }
    return false;
}

/**
 * 辅助函数：解析 WHOIS 日期字符串为标准格式
 */
function parse_whois_date($date_str) {
    if (empty($date_str)) {
        return "";
    }
    // 去除 TWNIC 等附带的括号时区说明，如 "(UTC+8)"
    $cleaned = preg_replace('/\s*\([^)]*\)\s*$/', '', trim($date_str));
    // 兼容 .kr 等使用的 "2020. 01. 02." 或 "2020.01.02" 格式
    $cleaned = preg_replace('/^(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\.?$/', '$1-$2-$3', $cleaned);
    $timestamp = strtotime($cleaned);
    return $timestamp ? date('Y-m-d H:i:s', $timestamp) : "";
}

/**
 * 核心 WHOIS 文本解析器
 */
function parse_whois_text($raw, $suffix) {
    $registrar_patterns = [
        '/Registrar:\s*(.*)/i',
        '/Sponsoring Registrar:\s*(.*)/i',
        '/Registrar Name:\s*(.*)/i',
        '/Registration Service Provider:\s*(.*)/i'
    ];
    
    $creation_patterns = [
        '/Creation Date:\s*(.*)/i',
        '/Registration Time:\s*(.*)/i',
        '/Created On:\s*(.*)/i',
        '/Registered on:\s*(.*)/i',
        '/Registered Date\s*:\s*(.*)/i',
        '/Record created on\s*(.*)/i',
        '/\[Created on\]\s*(.*)/i',
        '/^Created:\s*(.*)/im'
    ];
    
    $expiration_patterns = [
        '/Registry Expiry Date:\s*(.*)/i',
        '/Registrar Registration Expiration Date:\s*(.*)/i',
        '/Expiration Time:\s*(.*)/i',
        '/Expiration Date\s*:\s*(.*)/i',
        '/Expiry Date:\s*(.*)/i',
        '/Renewal date:\s*(.*)/i',
        '/Record expires on\s*(.*)/i',
        '/\[Expires on\]\s*(.*)/i',
        '/^Expire Date:\s*(.*)/im',
        '/^expires:\s*(.*)/im',
        '/^paid-till:\s*(.*)/im'
    ];
    
    $status_patterns = [
        '/Domain Status:\s*(.*)/i',
        '/Registration status:\s*(.*)/i',
        '/\[State\]\s*(.*)/i',
        '/^Status:\s*(.*)/im',
        '/^state:\s*(.*)/im'
    ];
    
    $ns_patterns = [
        '/Name Server:\s*([^\s\r\n]*)/i',
        '/Nserver:\s*([^\s\r\n]*)/i',
        '/\[Name Server\]\s*([^\s\r\n]*)/i',
        '/Host Name\s*:\s*([^\s\r\n]*)/i'
    ];

    $registrant_patterns = ['/Registrant Name:\s*(.*)/i', '/Registrant:\s*(.*)/i'];
    $email_patterns = ['/Registrant Contact Email:\s*(.*)/i', '/Registrant Email:\s*(.*)/i'];

    $creation_time = parse_whois_date(match_field($creation_patterns, $raw));
    $expiration_time = parse_whois_date(match_field($expiration_patterns, $raw));
    $registrar_name = match_field($registrar_patterns, $raw);
    $registrant_name = match_field($registrant_patterns, $raw);
    $registrant_email = match_field($email_patterns, $raw);

    // 解析多条状态（兼容 EPP 多行状态、TWNIC 逗号分隔以及 .ru/.su 的 state 字段）
    $raw_statuses = match_field_multi($status_patterns, $raw);
    $domain_status = [];
    foreach ($raw_statuses as $status_line) {
        // 若包含逗号（如 "REGISTERED, DELEGATED, VERIFIED"），先按逗号拆分
        $items = strpos($status_line, ',') !== false ? explode(',', $status_line) : [$status_line];
        foreach ($items as $item) {
            // 去除 EPP 状态后面可能附带的 URL 说明（如 "clientTransferProhibited https://icann.org/epp#..."）
            $parts = preg_split('/\s+/', trim($item));
            $clean_status = $parts[0] ?? '';
            if (!empty($clean_status)) {
                $domain_status[] = $clean_status;
            }
        }
    }
    $domain_status = array_values(array_unique($domain_status));
    
    // 解析 Name Server（兼容标准单行字段及 TWNIC / Nominet / NIC.it 多行块格式）
    $ns_array = match_field_multi($ns_patterns, $raw);
    if (empty($ns_array) && preg_match('/(?:Domain servers in listed order|Name servers|Nameservers):?\s*\r?\n((?:[ \t]+[^\r\n]+\r?\n?)+)/i', $raw, $ns_block)) {
        $lines = preg_split('/\r?\n/', trim($ns_block[1]));
        foreach ($lines as $line) {
            $parts = preg_split('/\s+/', trim($line));
            $host = $parts[0] ?? '';
            if (!empty($host)) {
                $ns_array[] = $host;
            }
        }
    }
    $ns_array = array_map(function ($ns) {
        return strtolower(rtrim(trim($ns), '.'));
    }, $ns_array);
    $ns_array = array_values(array_unique(array_filter($ns_array)));
    
    if (preg_implode_check(['REDACTED', 'Privacy', 'WhoisGuard', 'SuperPrivacy', 'Protected', 'grs-whois', 'Private Person'], $registrant_name)) {
        $registrant_name = "";
    }
    if (preg_implode_check(['redacted', 'privacy', 'whoisguard', 'anonym'], $registrant_email)) {
        $registrant_email = "";
    }

    return [
        'registrar_name'  => $registrar_name ?: "",
        'creation_time'   => $creation_time ?: "",
        'expiration_time' => $expiration_time ?: "",
        'domain_status'   => $domain_status,
        'name_server'     => $ns_array,
        'registrant_name' => $registrant_name ?: "",
        'registrant_email'=> $registrant_email ?: ""
    ];
}