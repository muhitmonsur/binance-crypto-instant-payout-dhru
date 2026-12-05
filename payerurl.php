<?php
defined("DEFINE_MY_ACCESS") or die ('<h1 style="color: #C00; text-align: center;"><strong>Restricted Access</strong></h1>');

function payerurl_config() {
    $configarray = array(
        'name' => array('Type' => 'System','Value' => 'USDT, ETH, BTC, Binance Pay(Payerurl)'),
        'payerurl_public_key' => array('Name'=>'Payerurl Public Key', 'Type' => 'text','Value' => '','Size' => '40','Description' => '<a href="https://dash.payerurl.com/" target="_blank" rel="noopener noreferrer" style="color:blue;">Get API Public and Secret key</a>'),
        'payerurl_secret_key' => array('Name'=>'Payerurl Secret Key', 'Type' => 'text','Value' => '','Size' => '40'),
        'trc20_network_fee' => array('Name'=>'TRC20 Network Fee', 'Type' => 'text','Value' => '1','Size' => '10'),
        'email' => array('Name' => 'Payerurl Email','Type' => 'text','Size' => '40','Description' => 'Login Mail.'),
        'SendBox' => array('Name' => 'Demo Mode SendBox ','Type' => 'yesno'),
        'info' => array('Name' => 'Other Information','Type' => 'textarea','Cols' => '5','Rows' => '10')
    );
    return $configarray;
}

/**
 * Shared helpers (also used by payerurl_res.php)
 */
if (!function_exists('payerurl_keys_configured')) {
    function payerurl_keys_configured($publicKey, $secretKey) {
        return trim((string) $publicKey) !== '' && trim((string) $secretKey) !== '';
    }
}

if (!function_exists('payerurl_sign')) {
    // Same signing as the PayerURL server: drop empty values, ksort, http_build_query, HMAC-SHA256
    function payerurl_sign(array $data, $secretKey) {
        $data = array_filter($data, function ($v) { return $v !== '' && $v !== null; });
        ksort($data);
        return hash_hmac('sha256', http_build_query($data), trim((string) $secretKey));
    }
}

if (!function_exists('payerurl_log')) {
    // ✅ Log OUTSIDE the web root and WITHOUT secrets / signatures
    function payerurl_log($line) {
        $dir = dirname(__DIR__, 3) . '/payerurl_logs';      // adjust if your web root differs
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        @file_put_contents($dir . '/dhru_payerurl.log', date('Y-m-d H:i:s') . ' ' . $line . PHP_EOL, FILE_APPEND | LOCK_EX);
    }
}

function payerurl_link($PARAMS) {
    global $lng_languag;

    $publicKey = trim((string) ($PARAMS['payerurl_public_key'] ?? ''));
    $secretKey = trim((string) ($PARAMS['payerurl_secret_key'] ?? ''));

    // ✅ Never create a payment if the merchant has not saved API keys
    if (!payerurl_keys_configured($publicKey, $secretKey)) {
        return '<p style="color:red;">Payment method is not configured. Please contact the store owner.</p>';
    }

    $invoiceid         = (string) $PARAMS['invoiceid'];
    $invoiceWithoutFee = $PARAMS['amount'];
    $trc20_network_fee = formatCurrency2($PARAMS['trc20_network_fee'] ?? 0);
    $invoicetotal      = formatCurrency2($PARAMS['amount']) + $trc20_network_fee;

    $description = "Invoice Amount: $invoiceWithoutFee <br>TRC20 fee: $trc20_network_fee USDT<br>Item qty: ";

    $items = array(
        'name'  => trim($description),
        'qty'   => 1,
        'price' => $invoicetotal,
    );

    $systemUrl = rtrim((string) $PARAMS['systemurl'], '/') . '/';

    $args = [
        'order_id'      => $invoiceid,
        'amount'        => $invoicetotal,
        'currency'      => empty($PARAMS['currency']) ? "usdt" : strtolower($PARAMS['currency']),
        'items'         => [0 => $items],
        'billing_fname' => empty($PARAMS['clientdetails']['firstname']) ? "undefine" : trim($PARAMS['clientdetails']['firstname']),
        'billing_lname' => empty($PARAMS['clientdetails']['lastname']) ? "undefine" : trim($PARAMS['clientdetails']['lastname']),
        'billing_email' => empty($PARAMS['clientdetails']['email']) ? "undefine@gmail.com" : trim($PARAMS['clientdetails']['email']),
        'redirect_to'   => $systemUrl . 'settings/statement',
        // ✅ Fixed URL instead of the raw REQUEST_URI (which an attacker could control)
        'cancel_url'    => $systemUrl . 'viewinvoice/id/' . rawurlencode($invoiceid),
        'notify_url'    => $systemUrl . 'payerurl_res.php',
        'type'          => 'dhru',
    ];

    ksort($args);
    $query     = http_build_query($args);
    $signature = hash_hmac('sha256', $query, $secretKey);
    $authStr   = base64_encode(sprintf('%s:%s', $publicKey, $signature));

    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, 'https://api-v2.payerurl.com/api/payment');
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_HEADER, false);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 10);
    curl_setopt($ch, CURLOPT_TIMEOUT, 30);
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $query);
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        'Content-Type: application/x-www-form-urlencoded;charset=UTF-8',
        'Authorization: Bearer ' . $authStr,
    ]);
    $raw      = curl_exec($ch);
    $httpCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlErr  = curl_error($ch);
    curl_close($ch);

    // ✅ No keys, signatures or customer data in the log
    payerurl_log("create invoice={$invoiceid} http={$httpCode}" . ($curlErr ? " curl_error={$curlErr}" : ''));

    $response = json_decode((string) $raw);

    if ($httpCode === 200 && !empty($response->redirectTO)) {
        $url = (string) $response->redirectTO;
        // ✅ Only follow PayerURL links, and escape for HTML
        $host = parse_url($url, PHP_URL_HOST);
        if (parse_url($url, PHP_URL_SCHEME) === 'https' && is_string($host) && preg_match('/(^|\.)payerurl\.com$/i', $host)) {
            $label = isset($lng_languag["invoicespaynow"]) ? $lng_languag["invoicespaynow"] : 'Pay Now';
            return '<a class="btn btn-primary pt-3 pb-3" href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '">'
                . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '</a>';
        }
    }

    return '<p style="color:red;">An error occurred. Please try again or contact support.</p>';
}
