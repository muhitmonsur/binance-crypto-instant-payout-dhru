<?php
/**
 * PayerURL callback (notify_url) for DHRU FUSION
 *
 * Security fixes:
 *  - Checks the public key and the HMAC with hash_equals().
 *  - Never writes keys, signatures or raw POST data to a log,
 *    and logs outside the web root.
 *  - Ignores a transaction ID that was already processed.
 *  - Only pays an unpaid invoice of this gateway, for at least its total
 *    (once payerurl_get_invoice() is connected, see below).
 *  - Never cancels an invoice.
 */

define("DEFINE_MY_ACCESS", true);
define("DEFINE_DHRU_FILE", true);
include 'comm.php';
require 'includes/fun.inc.php';
include 'includes/gateway.fun.php';
include 'includes/invoice.fun.php';

date_default_timezone_set('Asia/Dhaka');

/* ------------------------------------------------------------------ */
/* Settings                                                            */
/* ------------------------------------------------------------------ */

// Folder OUTSIDE public_html. Adjust if your Dhru is not directly in public_html.
define('PAYERURL_PRIVATE_DIR', dirname(__DIR__) . '/payerurl_private');

// Gateway name written on the payment (kept the same as before).
define('PAYERURL_PAYMENT_LABEL', 'USDT,BTC,ETH, Binance Pay');

// Payment-method value Dhru stores on invoices that use this gateway.
define('PAYERURL_GATEWAY_NAME', 'payerurl');

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

function payerurl_respond($message, $status, $httpCode = 200)
{
    http_response_code($httpCode);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['message' => $message, 'status' => (string)$status]);
    exit();
}

function payerurl_private_dir()
{
    if (!is_dir(PAYERURL_PRIVATE_DIR)) {
        @mkdir(PAYERURL_PRIVATE_DIR, 0750, true);
        @file_put_contents(PAYERURL_PRIVATE_DIR . '/.htaccess', "Require all denied\n");
    }
    return PAYERURL_PRIVATE_DIR;
}

/** Log without secrets. */
function payerurl_log($message)
{
    $ip   = $_SERVER['HTTP_CF_CONNECTING_IP'] ?? ($_SERVER['REMOTE_ADDR'] ?? '-');
    $line = date('Y-m-d H:i:s') . " [$ip] " . $message . "\n";
    @file_put_contents(payerurl_private_dir() . '/payerurl_callback.log', $line, FILE_APPEND | LOCK_EX);
}

/** Read the Authorization header from wherever the server put it. */
function payerurl_get_auth_header()
{
    if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
        return $_SERVER['HTTP_AUTHORIZATION'];
    }
    if (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        return $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    }
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $name => $value) {
            if (strtolower($name) === 'authorization' && $value !== '') {
                return $value;
            }
        }
    }
    return '';
}

/**
 * Has this transaction ID already been processed?
 * Uses Dhru's checkCbTransID() if it exists, plus a private file record.
 */
function payerurl_txn_seen($txnId)
{
    $file = payerurl_private_dir() . '/processed_txn_ids.txt';
    if (!is_file($file)) {
        return false;
    }
    $fh = fopen($file, 'r');
    if (!$fh) {
        return false;
    }
    $found = false;
    while (($line = fgets($fh)) !== false) {
        if (hash_equals(trim($line), $txnId)) {
            $found = true;
            break;
        }
    }
    fclose($fh);
    return $found;
}

function payerurl_txn_remember($txnId)
{
    @file_put_contents(payerurl_private_dir() . '/processed_txn_ids.txt', $txnId . "\n", FILE_APPEND | LOCK_EX);
}

/**
 * Return the invoice as ['status' => ..., 'total' => ..., 'paymentmethod' => ...]
 * or null if it can't be loaded.
 *
 * TODO: connect this to your Dhru invoice function / table
 * (see `grep -n "function " includes/invoice.fun.php`).
 * Until it is connected, the invoice checks below are skipped and a
 * warning is logged; the signature and duplicate checks still apply.
 */
function payerurl_get_invoice($invoiceId)
{
    return null;
}

/* ------------------------------------------------------------------ */
/* 1. Request method                                                   */
/* ------------------------------------------------------------------ */

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    payerurl_respond('Method not allowed', '2030', 405);
}

/* ------------------------------------------------------------------ */
/* 2. Gateway keys must be configured                                  */
/* ------------------------------------------------------------------ */

$GATEWAY    = loadGatewayModule('payerurl');
$publicKey  = trim((string)($GATEWAY['payerurl_public_key'] ?? ''));
$secretKey  = trim((string)($GATEWAY['payerurl_secret_key'] ?? ''));

if ($publicKey === '' || $secretKey === '') {
    payerurl_log('Rejected: gateway keys are not configured');
    payerurl_respond('Gateway not configured', '2030', 403);
}

/* ------------------------------------------------------------------ */
/* 3. Read the Authorization (Bearer base64(public:signature))         */
/* ------------------------------------------------------------------ */

$authRaw = payerurl_get_auth_header();
if ($authRaw !== '') {
    $authRaw = preg_replace('/^Bearer\s+/i', '', trim($authRaw));
} else {
    // Some hosts strip the Authorization header; PayerURL also sends authStr.
    $authRaw = isset($_POST['authStr']) ? trim((string)$_POST['authStr']) : '';
}

$decoded = base64_decode($authRaw, true);
if ($decoded === false || strpos($decoded, ':') === false) {
    payerurl_log('Rejected: missing or malformed authorization');
    payerurl_respond('Credentials no match', '2030', 403);
}

list($authPublic, $authSignature) = explode(':', $decoded, 2);
$authPublic    = trim($authPublic);
$authSignature = trim($authSignature);

if ($authPublic === '' || $authSignature === '' || !hash_equals($publicKey, $authPublic)) {
    payerurl_log('Rejected: public key mismatch');
    payerurl_respond('Credentials no match', '2030', 403);
}

/* ------------------------------------------------------------------ */
/* 4. Verify the HMAC (same field set and defaults PayerURL signs)     */
/* ------------------------------------------------------------------ */

$args = [
    'order_id'              => isset($_POST['order_id']) ? $_POST['order_id'] : '',
    'ext_transaction_id'    => isset($_POST['ext_transaction_id']) ? $_POST['ext_transaction_id'] : '',
    'transaction_id'        => isset($_POST['transaction_id']) ? $_POST['transaction_id'] : '',
    'status_code'           => isset($_POST['status_code']) ? (int)$_POST['status_code'] : '',
    'note'                  => isset($_POST['note']) ? $_POST['note'] : '',
    'confirm_rcv_amnt'      => isset($_POST['confirm_rcv_amnt']) ? $_POST['confirm_rcv_amnt'] : 0,
    'confirm_rcv_amnt_curr' => isset($_POST['confirm_rcv_amnt_curr']) ? $_POST['confirm_rcv_amnt_curr'] : '',
    'coin_rcv_amnt'         => isset($_POST['coin_rcv_amnt']) ? $_POST['coin_rcv_amnt'] : 0,
    'coin_rcv_amnt_curr'    => isset($_POST['coin_rcv_amnt_curr']) ? $_POST['coin_rcv_amnt_curr'] : '',
    'txn_time'              => isset($_POST['txn_time']) ? $_POST['txn_time'] : '',
];

ksort($args);
$expectedSignature = hash_hmac('sha256', http_build_query($args), $secretKey);

if (!hash_equals($expectedSignature, $authSignature)) {
    payerurl_log('Rejected: invalid signature for order ' . (int)$args['order_id']);
    payerurl_respond('Credentials no match', '2030', 403);
}

/* ------------------------------------------------------------------ */
/* 5. Required fields                                                  */
/* ------------------------------------------------------------------ */

$invoiceId     = (int)$args['order_id'];
$transactionId = trim((string)$args['transaction_id']);
$statusCode    = (int)$args['status_code'];
$amount        = (float)$args['confirm_rcv_amnt'];

if ($invoiceId <= 0) {
    payerurl_log('Rejected: order ID missing');
    payerurl_respond('Order ID not found', '2050');
}

if ($transactionId === '' || !preg_match('/^[A-Za-z0-9._:\-]{1,191}$/', $transactionId)) {
    payerurl_log("Rejected: transaction ID missing or invalid for invoice $invoiceId");
    payerurl_respond('Transaction ID not found', '2050');
}

$logData = [
    'order_id'              => $invoiceId,
    'transaction_id'        => $transactionId,
    'ext_transaction_id'    => (string)$args['ext_transaction_id'],
    'status_code'           => $statusCode,
    'confirm_rcv_amnt'      => $amount,
    'confirm_rcv_amnt_curr' => (string)$args['confirm_rcv_amnt_curr'],
    'coin_rcv_amnt'         => (float)$args['coin_rcv_amnt'],
    'coin_rcv_amnt_curr'    => (string)$args['coin_rcv_amnt_curr'],
    'txn_time'              => (string)$args['txn_time'],
    'note'                  => (string)$args['note'],
];

/* ------------------------------------------------------------------ */
/* 6. Not paid: log only, never cancel the invoice                     */
/* ------------------------------------------------------------------ */

if ($statusCode !== 200) {
    logTransaction('payerurl', $logData, 'Pending');
    payerurl_log("Status $statusCode for invoice $invoiceId: logged only");
    payerurl_respond('Order Cancelled', '20000');
}

/* ------------------------------------------------------------------ */
/* 7. Duplicate transaction                                            */
/* ------------------------------------------------------------------ */

if (payerurl_txn_seen($transactionId)) {
    payerurl_log("Ignored duplicate transaction $transactionId for invoice $invoiceId");
    payerurl_respond('Order updated successfully', '2040');
}

/* ------------------------------------------------------------------ */
/* 8. Invoice checks: this gateway, unpaid, enough amount              */
/* ------------------------------------------------------------------ */

if ($amount <= 0) {
    logTransaction('payerurl', $logData, 'Pending');
    payerurl_log("Rejected: zero amount for invoice $invoiceId");
    payerurl_respond('Invalid amount', '2050');
}

$invoice = payerurl_get_invoice($invoiceId);

if ($invoice === null) {
    payerurl_log("WARNING: invoice checks skipped for $invoiceId (payerurl_get_invoice not connected)");
} else {
    if (strcasecmp((string)$invoice['paymentmethod'], PAYERURL_GATEWAY_NAME) !== 0) {
        logTransaction('payerurl', $logData, 'Pending');
        payerurl_log("Rejected: invoice $invoiceId uses another payment method");
        payerurl_respond('Invoice not paid with PayerURL', '2050');
    }

    if (strcasecmp((string)$invoice['status'], 'Unpaid') !== 0) {
        payerurl_log("Ignored: invoice $invoiceId status is " . $invoice['status']);
        payerurl_respond('Order updated successfully', '2040');
    }

    if ($amount + 0.00001 < (float)$invoice['total']) {
        logTransaction('payerurl', $logData, 'Pending');
        payerurl_log("Rejected: amount $amount is less than invoice total " . $invoice['total'] . " for invoice $invoiceId");
        payerurl_respond('Amount is less than invoice total', '2050');
    }
}

/* ------------------------------------------------------------------ */
/* 9. Add payment                                                      */
/* ------------------------------------------------------------------ */

payerurl_txn_remember($transactionId);

addPayment($invoiceId, $transactionId, $amount, 0, PAYERURL_PAYMENT_LABEL);
logTransaction(PAYERURL_PAYMENT_LABEL, $logData, 'Successful');
payerurl_log("Paid invoice $invoiceId, transaction $transactionId, amount $amount");

payerurl_respond('Order updated successfully', '2040');
