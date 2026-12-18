<?php

namespace CleanTalk;

use CleanTalk\CleantalkVerdict;
use CleanTalk\HTTP\CleantalkResponse;
use CleanTalk\HTTP\Helper;
use CleanTalk\HTTP\Request;
use CleanTalk\HTTP\Response;

class CleantalkAntispam
{
    const VERSION = '4.5.0';
    const MODERATE_URL = 'https://moderate.cleantalk.org/api2.0';
    const BOT_DETECTOR_LIBRARY_URL = 'https://fd.cleantalk.org/ct-bot-detector-wrapper.js';
    const EVENT_TOKEN_FIELD_NAME = 'ct_bot_detector_event_token';
    const EMAIL_ADDRESS_REGEXP = '/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/';
    const JS_CHECK_COOKIE_NAME = 'ct_js_check';
    const JS_CHECK_SCRIPT_NAME = 'ct-js-check.js';
    const DEFAULT_MODERATE_TIMEOUT = 2;

    /**
     * @var string Access key for CleanTalk API
     */
    private $access_key;
    /**
     * @var string Is bot detector included
     */
    private $event_token_enabled = null;
    /**
     * @var string Event token for CleanTalk API
     */
    private $event_token;
    /**
     * @var bool
     */
    private $block_no_js_visitor = false;
    /**
     * @var bool Whether to confirm positive forced-offline verdicts with the cloud
     */
    private $forced_offline_cloud_check_enabled = false;
    /**
     * @var string|null Why the verdict has been made locally
     */
    private $offline_reason = null;
    /**
     * @var string Nickname of the sender
     */
    private $nickname;
    /**
     * @var string Email of the sender
     */
    private $email;

    /**
     * @var string Message content
     */
    private $message;

    /**
     * @var string IP address of the sender
     */
    private $ip;

    /**
     * @var int|null Form filling time in seconds
     */
    private $submit_time = null;

    /**
     * @var int|null Honeypot check status: 1 - the honeypot field is empty, 0 - the honeypot field is filled
     */
    private $honeypot_field = null;

    /**
     * @var array Custom data to be merged into the sender_info parameter
     */
    private $custom_sender_info = array();

    /**
     * @var string Method name for the CleanTalk API request
     */
    private $method_name;

    /**
     * @var CleantalkVerdict Verdict object to store the result of the CleanTalk check
     */
    private $verdict;

    /**
     * @var array Suggestions for improving the data quality
     */
    private $improvement_suggestions  = array();

    /**
     * @var array Stack of method calls for fluid interface
     */
    private $fluid_call_stack = array();

    /**
     * @var CleantalkResponse Response object from the CleanTalk API
     */
    private $cleantalk_response;

    /**
     * @var false|string CleanTalk request data in JSON format
     */
    private $cleantalk_request_data;

    /**
     * @var array Data container to get the data from the form, usually is $_POST
     */
    private $data_container;

    /**
     * ------------ Construction kit methods ------------
     */

    /**
     * Constructor for the CleanTalkCheck class.
     *
     * @param string $accessKey Access key for CleanTalk API
     * @psalm-suppress PossiblyUnusedParam
     */
    public function __construct($accessKey, $email = '', $user_name_field = '', $message_field = '', $type_form = '')
    {
        $this->access_key = $accessKey;
        $this->verdict = new CleantalkVerdict();
        //default data preparing
        $this->data_container = $_POST;
        if (isset($this->data_container[static::EVENT_TOKEN_FIELD_NAME])) {
            $this->event_token = $this->data_container[static::EVENT_TOKEN_FIELD_NAME];
        }
        $this->ip = Helper::ipGet();
        if ($email) {
            $this->email = $email;
        } else {
            $this->setEmailAutomatically();
        }
    }

    private function setEmailAutomatically()
    {
        foreach ($this->data_container as $_key => $value) {
            if (is_string($value) && preg_match(static::EMAIL_ADDRESS_REGEXP, $value)) {
                $this->email = $value;
                break;
            }
        }
    }

    /**
     * ------------ Frontend methods ------------
     */

    /**
     * Get the frontend HTML code for the CleanTalk bot detector and the offline JavaScript check.
     *
     * @param string|bool $access_key Access key for CleanTalk API, required for the offline JavaScript check
     * @param bool $warn_if_js_disabled Flag to include a warning if JavaScript is disabled
     * @return string HTML code
     */
    public static function getFrontendHTMLCode($access_key = '', $warn_if_js_disabled = false, $options = array())
    {
        // BC: the first parameter used to be $warn_if_js_disabled
        if (is_bool($access_key)) {
            $warn_if_js_disabled = $access_key;
            $access_key = '';
        }

        // Optional CSP nonce: getFrontendHTMLCode($key, false, array('nonce' => $nonce))
        $nonce_attr = '';
        if (is_array($options) && !empty($options['nonce']) && is_string($options['nonce'])) {
            $nonce_attr = sprintf(' nonce="%s"', htmlspecialchars($options['nonce'], ENT_QUOTES));
        }

        $html = sprintf(
            '<script%s src="%s"></script>',
            $nonce_attr,
            htmlspecialchars(static::BOT_DETECTOR_LIBRARY_URL . '?version=' . self::VERSION, ENT_QUOTES)
        );

        $key_attr = htmlspecialchars(static::getJsCheckHash($access_key), ENT_QUOTES);
        $js_check_url = static::getJsCheckScriptUrl();

        if (defined('CLEANTALK_JS_URL') && $js_check_url !== null) {
            // Explicit opt-in: external, cacheable file
            $html .= sprintf(
                '<script%s src="%s" data-ct-js-key="%s"></script>',
                $nonce_attr,
                htmlspecialchars($js_check_url, ENT_QUOTES),
                $key_attr
            );
        } else {
            // Default: inline, nothing to copy or route
            $inline = static::getJsCheckInlineCode();
            if ($inline !== null) {
                $html .= sprintf(
                    '<script%s data-ct-js-key="%s">%s</script>',
                    $nonce_attr,
                    $key_attr,
                    $inline
                );
            } elseif ($js_check_url !== null) {
                // Fallback if the file could not be read
                $html .= sprintf(
                    '<script%s src="%s" data-ct-js-key="%s"></script>',
                    $nonce_attr,
                    htmlspecialchars($js_check_url, ENT_QUOTES),
                    $key_attr
                );
            }
        }

        if ($warn_if_js_disabled) {
            $html .= '<noscript><div>Please, enable JavaScript in the browser to process the form</div></noscript>';
        }

        return $html;
    }

    /**
     * Contents of js/ct-js-check.js, safe to embed into an inline <script>.
     * Returns null if the file cannot be read.
     *
     * @return string|null
     */
    protected static function getJsCheckInlineCode()
    {
        static $code = false;

        if ($code === false) {
            $code = null;
            $path = dirname(__DIR__) . '/js/ct-js-check.js'; // adjust if the class is not in src/
            if (is_readable($path)) {
                $content = file_get_contents($path);
                if (is_string($content) && $content !== '') {
                    // Strip BOM and make sure the file cannot close the tag early
                    $content = preg_replace('/^\xEF\xBB\xBF/', '', $content);
                    $code = str_ireplace('</script', '<\/script', trim($content));
                }
            }
        }

        return $code;
    }

    /**
     * Build the hash proving that JavaScript is executed in the visitor browser.
     *
     * The value must be identical when the page is rendered and when the form is checked,
     * so it is derived only from data available on both sides without any storage.
     *
     * @param string $access_key Access key for CleanTalk API
     * @return string sha256 hex digest
     */
    private static function getJsCheckHash($access_key)
    {
        $email = defined('CLEANTALK_ACCOUNT_EMAIL') ? (string)CLEANTALK_ACCOUNT_EMAIL : '';
        $salt = defined('CLEANTALK_SALT') ? (string)CLEANTALK_SALT : '';

        return hash('sha256', (string)$access_key . $email . $salt);
    }

    /**
     * Get the public URL of the JavaScript check file shipped with the library.
     *
     * @return string|null Null if the library directory is not reachable from the web
     */
    private static function getJsCheckScriptUrl()
    {
        if (defined('CLEANTALK_JS_URL')) {
            return rtrim((string)CLEANTALK_JS_URL, '/')
                . '/' . static::JS_CHECK_SCRIPT_NAME . '?version=' . self::VERSION;
        }

        $doc_root = !empty($_SERVER['DOCUMENT_ROOT']) ? realpath($_SERVER['DOCUMENT_ROOT']) : false;
        $js_dir = realpath(__DIR__ . '/../js');

        if ($doc_root === false || $js_dir === false) {
            return null;
        }

        $doc_root = rtrim(str_replace('\\', '/', $doc_root), '/');
        $js_dir = str_replace('\\', '/', $js_dir);

        if (strpos($js_dir, $doc_root . '/') !== 0) {
            return null;
        }

        return substr($js_dir, strlen($doc_root))
            . '/' . static::JS_CHECK_SCRIPT_NAME . '?version=' . self::VERSION;
    }

    /**
     * ------------ Offline mode methods ------------
     */

    /**
     * Check if the moderate server should not be requested at all.
     *
     * @return bool
     */
    private function isForcedOfflineMode()
    {
        return defined('CLEANTALK_OFFLINE_MODE') && CLEANTALK_OFFLINE_MODE;
    }

    /**
     * Check if the offline protection is set up by the integration.
     *
     * The required constants act as the opt-in marker, so integrations made before the offline protection
     * keep passing requests through when the moderate server is unreachable.
     *
     * @return bool
     */
    private function isOfflineProtectionConfigured()
    {
        return defined('CLEANTALK_SALT') && (string)constant('CLEANTALK_SALT') !== ''
            && defined('CLEANTALK_ACCOUNT_EMAIL') && (string)constant('CLEANTALK_ACCOUNT_EMAIL') !== '';
    }

    /**
     * Get the moderate server response timeout in seconds.
     *
     * @return int
     */
    private function getModerateTimeout()
    {
        if (defined('CLEANTALK_MODERATE_TIMEOUT') && (int)CLEANTALK_MODERATE_TIMEOUT > 0) {
            return (int)CLEANTALK_MODERATE_TIMEOUT;
        }

        return static::DEFAULT_MODERATE_TIMEOUT;
    }

    /**
     * Check if the visitor returned the hash issued by getFrontendHTMLCode().
     *
     * @return bool
     */
    private function isJsCheckPassed()
    {
        $received =
            isset($_COOKIE[static::JS_CHECK_COOKIE_NAME]) ?
            $_COOKIE[static::JS_CHECK_COOKIE_NAME] :
            null;

        if (!is_string($received) || $received === '') {
            return false;
        }

        return hash_equals(static::getJsCheckHash($this->access_key), $received);
    }

    /**
     * Make the verdict locally, without the moderate server.
     *
     * @param string $reason Why the local verdict is used
     */
    private function applyOfflineVerdict($reason)
    {
        $this->offline_reason = $reason;
        $this->verdict->offline = true;

        if ($this->isJsCheckPassed()) {
            $this->verdict->allow = 1;
            $this->verdict->comment = 'Offline mode: the JavaScript check has been passed.';
            return;
        }

        $this->verdict->allow = 0;
        $this->verdict->comment = 'Please, enable JavaScript to process the form.';
    }

    /**
     * ------------ Internal processing methods ------------
     */

    /**
     * Get the response from the CleanTalk API.
     *
     * @return CleantalkResponse Response object from the CleanTalk API
     */
    private function getCleanTalkResponse($use_offline_timeout = false, $offline_allow_confirmation = false)
    {
        $http = new Request();
        $this->cleantalk_request_data = $this->prepareCleanTalkRequestData($offline_allow_confirmation);
        $http->setUrl(static::MODERATE_URL)
             ->setData($this->cleantalk_request_data);

        // Without the offline fallback a short timeout would only turn slow answers into errors
        if ($this->isOfflineProtectionConfigured() || $use_offline_timeout) {
            $timeout = $this->getModerateTimeout();
            $http->setOptions(array(
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_CONNECTTIMEOUT => $timeout,
            ));
        }

        $response_raw = $http->request();
        $http_code = $http->response instanceof Response ? (int)$http->response->getResponseCode() : 0;

        // Request::request() returns array|bool on transport failure, json_decode() would throw a TypeError on PHP 8+
        if (!is_string($response_raw)) {
            $error = is_array($response_raw) && !empty($response_raw['error'])
                ? (string)$response_raw['error']
                : 'Empty or invalid response received from the CleanTalk server';
            return new CleantalkResponse(null, null, $error);
        }

        // Anything but HTTP 200 with a JSON object is treated as the server being unreachable
        if ($http_code !== 200) {
            return new CleantalkResponse(null, null, 'HTTP code ' . $http_code);
        }

        $decoded = @json_decode($response_raw);
        if (!is_object($decoded)) {
            return new CleantalkResponse(null, null, 'Unexpected response from the moderate server');
        }

        return new CleantalkResponse($decoded, null);
    }

    /**
     * Get all HTTP headers from the current request
     *
     * @return string JSON encoded headers or empty string if not available
     */
    private function getAllHeaders()
    {
        // Try apache_request_headers() first
        $ct_tmp = function_exists('apache_request_headers') ? apache_request_headers() : [];

        // Fallback for Nginx or other servers - parse from $_SERVER
        if ( empty($ct_tmp) ) {
            $ct_tmp = Helper::httpGetHeaders();
        }

        // Remove sensitive headers before sending them to the external service.
        $sensitive_headers = array(
            'cookie',
            'set-cookie',
            'authorization',
            'proxy-authorization',
            'x-csrf-token',
            'x-xsrf-token',
            'x-api-key',
            'api-key',
            'x-auth-token',
            'x-access-token',
            'x-forwarded-client-cert',
        );
        $sensitive_patterns = array(
            'token',
            'secret',
            'signature',
            'api-key',
            'apikey',
            'auth',
        );
        foreach ($ct_tmp as $header_name => $_value) {
            $normalized_header_name = strtolower($header_name);
            if (in_array($normalized_header_name, $sensitive_headers, true)) {
                unset($ct_tmp[$header_name]);
                continue;
            }
            foreach ($sensitive_patterns as $pattern) {
                if (strpos($normalized_header_name, $pattern) !== false) {
                    unset($ct_tmp[$header_name]);
                    break;
                }
            }
        }

        if ( empty($ct_tmp) ) {
            return '';
        }

        $json = json_encode($ct_tmp);

        if ( $json === false ) {
            return '';
        }

        return $json;
    }

    /**
     * Prepare the request data for the CleanTalk API.
     *
     * @return string JSON encoded request data
     */
    private function prepareCleanTalkRequestData($offline_allow_confirmation = false)
    {
        $sender_info = array_merge(
            array(
                'REFFERRER' => !empty($_SERVER['HTTP_REFERER']) ? $_SERVER['HTTP_REFERER'] : '',
            ),
            $this->custom_sender_info
        );
        if ($offline_allow_confirmation) {
            $sender_info['ct_offline_mode'] = 1;
            $sender_info['ct_offline_allow'] = 1;
        }

        $data = array(
            'method_name' => $this->method_name,
            'auth_key' => $this->access_key,
            'message' => $this->message,
            'sender_nickname' => $this->nickname,
            'sender_email' => $this->email,
            'sender_ip' => $this->ip,
            'js_on' => !empty($this->event_token) ? 1 : 0,
            'event_token' => $this->event_token,
            'agent' => 'php-cleantalk-check-' . static::VERSION,
            'all_headers' => $this->getAllHeaders(),
            'sender_info' => @json_encode($sender_info),
        );
        if ( isset($this->event_token_enabled) ) {
            $data['event_token_enabled'] = $this->event_token_enabled;
        }
        if ( isset($this->submit_time) ) {
            $data['submit_time'] = $this->submit_time;
        }
        if ( isset($this->honeypot_field) ) {
            $data['honeypot_field'] = $this->honeypot_field;
        }
        return @json_encode($data);
    }

    /**
     * Get the CleanTalk request data.
     *
     * @return string JSON encoded request data
     */
    public function getCleanTalkRequestData()
    {
        if (empty($this->cleantalk_request_data)) {
            return '';
        }
        $data = @json_decode($this->cleantalk_request_data);
        return $data ?: '';
    }

    /**
     * Verify the data before sending the request to CleanTalk API.
     */
    private function verifyData()
    {
        try {
            $this->checkAccessKey();
        } catch (\Exception $e) {
            $this->verdict->error = $e->getMessage();
            $this->verdict->allow = 1;
        }

        try {
            $this->checkEventToken();
        } catch (\Exception $e) {
            if ($this->block_no_js_visitor) {
                $this->verdict->error = $e->getMessage();
                $this->verdict->allow = 0;
                $this->verdict->comment = 'Please, enable JavaScript to process the form.';
            } else {
                $this->verdict->allow = 1;
            }
        }
    }

    /**
     * Check if the access key is valid.
     *
     * @throws \Exception If the access key is invalid
     */
    private function checkAccessKey()
    {
        if (empty($this->access_key)) {
            throw new \Exception('Access key is empty');
        }

        if (!is_string($this->access_key)) {
            throw new \Exception('Access key is not a string');
        }
    }

    /**
     * Check if the event token is valid.
     *
     * @throws \Exception If the event token is invalid
     */
    private function checkEventToken()
    {
        if (empty($this->event_token)) {
            throw new \Exception('Event token is empty');
        }

        if (!is_string($this->event_token)) {
            throw new \Exception('Event token is not a string');
        }

        if (strlen($this->event_token) !== 64) {
            throw new \Exception('Event token is not valid');
        }
    }

    /**
     * Perform actions before returning the verdict.
     *
     * @return CleantalkVerdict Verdict object with the result of the CleanTalk check
     */
    private function beforeReturnVerdict()
    {
        $this->verdict->allow = (int) (bool) $this->verdict->allow;
        $this->setImprovementSuggestions();
        return $this->verdict;
    }

    /**
     * ------------ Fluid public calls ------------
     */

    /**
     * Set the email of the sender.
     *
     * @param string $email Email of the sender
     * @return $this
     */
    public function setEmail($email)
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->email = is_string($email) ? $email : null;
        return $this;
    }

    /**
     * Set the nickname of the sender.
     *
     * @param string $nickname Nickname of the sender
     * @return $this
     */
    public function setNickName($nickname)
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->nickname = is_string($nickname) ? $nickname : null;
        return $this;
    }

    /**
     * Set the message content.
     *
     * @param string $message Message content
     * @return $this
     */
    public function setMessage($message)
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->message =  is_string($message) ? $message : null;
        return $this;
    }

    /**
     * Set the IP address of the sender.
     *
     * @param string|null $ip IP address of the sender
     * @return $this
     */
    public function setIP($ip = null)
    {
        $this->fluidCallStack(__FUNCTION__);
        if (!Helper::ipValidate($ip)) {
            $this->setImprovementSuggestion('critical', 'IP address is not valid, the value has been set form the request', 'setIP()');
        } else {
            $this->ip = $ip;
        }

        return $this;
    }

    /**
     * Enable blocking of visitors without JavaScript.
     *
     * @return $this
     */
    public function setDoBlockNoJSVisitor()
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->block_no_js_visitor = true;
        return $this;
    }

    /**
     * Enable a cloud check after a positive verdict in forced offline mode.
     *
     * @param bool $enabled
     * @return $this
     */
    public function setForcedOfflineCloudCheckEnabled($enabled = true)
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->forced_offline_cloud_check_enabled = (bool)$enabled;
        return $this;
    }

    /**
     * Set the event token.
     *
     * @param string|null $event_token Event token
     * @return $this
     */
    public function setEventTokenEnabled($event_token_enabled = null)
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->event_token_enabled = $event_token_enabled;
        return $this;
    }

    /**
     * Set the event token.
     *
     * @param string|null $event_token Event token
     * @return $this
     */
    public function setEventToken($event_token = null)
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->event_token = $event_token;
        return $this;
    }

    /**
     * Set the form filling time. Useful when the Bot Detector is not used.
     *
     * @param int|null $submit_time Seconds from the form page load till the form submit
     * @return $this
     */
    public function setSubmitTime($submit_time = null)
    {
        $this->fluidCallStack(__FUNCTION__);
        if (is_numeric($submit_time) && (float)$submit_time >= 0) {
            $this->submit_time = (int)$submit_time;
        } else {
            $this->submit_time = null;
            if ($submit_time !== null) {
                $this->setImprovementSuggestion('average', 'Submit time must be a non-negative number of seconds, the value has been ignored', 'setSubmitTime()');
            }
        }
        return $this;
    }

    /**
     * Set the honeypot check status.
     *
     * @param int|bool|null $honeypot_field 1 - the honeypot field is empty (passed), 0 - the honeypot field is filled (bot)
     * @return $this
     */
    public function setHoneypotField($honeypot_field = null)
    {
        $this->fluidCallStack(__FUNCTION__);
        if (is_bool($honeypot_field) || in_array($honeypot_field, array(0, 1, '0', '1'), true)) {
            $this->honeypot_field = (int)$honeypot_field;
        } else {
            $this->honeypot_field = null;
            if ($honeypot_field !== null) {
                $this->setImprovementSuggestion('average', 'Honeypot field status must be 1 (empty) or 0 (filled), the value has been ignored', 'setHoneypotField()');
            }
        }
        return $this;
    }

    /**
     * Set additional sender info data, e.g. array('has_scrolled' => 1).
     * The values are merged into the sender_info parameter and may override the default ones.
     *
     * @param array $sender_info
     * @return $this
     */
    public function setSenderInfo($sender_info)
    {
        $this->fluidCallStack(__FUNCTION__);
        if (is_array($sender_info)) {
            $this->custom_sender_info = $sender_info;
        } else {
            $this->setImprovementSuggestion('average', 'Sender info must be an array, the value has been ignored', 'setSenderInfo()');
        }
        return $this;
    }

    /**
     * Use the registration check method.
     *
     * @return $this
     */
    public function useRegistrationCheck()
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->method_name = 'check_newuser';
        return $this;
    }

    /**
     * Use the contact form check method.
     *
     * @return $this
     */
    public function useContactFormCheck()
    {
        $this->fluidCallStack(__FUNCTION__);
        $this->method_name = 'check_message';
        return $this;
    }

    /**
     * Set own data container.
     * @param $data_container
     *
     * @return $this
     */
    public function setCustomFormDataContainer($data_container)
    {
        $this->data_container = $data_container;
        return $this;
    }

    /**
     * Get the verdict from the CleanTalk API.
     *
     * @return CleantalkVerdict Verdict object with the result of the CleanTalk check
     */
    public function handle()
    {
        $this->verifyData();

        if ($this->verdict->error) {
            return $this->beforeReturnVerdict();
        }

        if (empty($this->method_name)) {
            $this->method_name = empty($this->message) ? 'check_newuser' : 'check_message';
        }

        if ($this->isForcedOfflineMode()) {
            $this->cleantalk_request_data = $this->prepareCleanTalkRequestData();
            $this->applyOfflineVerdict('The CLEANTALK_OFFLINE_MODE constant is enabled; the initial verdict was made locally.');

            if ($this->verdict->allow && $this->forced_offline_cloud_check_enabled) {
                $this->cleantalk_response = $this->getCleanTalkResponse(true, true);

                if ($this->cleantalk_response->error) {
                    $this->offline_reason = 'The moderate server could not confirm the offline verdict: '
                        . $this->cleantalk_response->error;
                } else {
                    $this->applyCloudVerdict();
                }
            }

            return $this->beforeReturnVerdict();
        }

        $this->cleantalk_response = $this->getCleanTalkResponse();

        if ($this->cleantalk_response->error) {
            if ($this->isOfflineProtectionConfigured()) {
                /** @psalm-suppress InvalidOperand */
                $this->applyOfflineVerdict('The moderate server is unreachable: ' . $this->cleantalk_response->error);
                return $this->beforeReturnVerdict();
            }

            /** @psalm-suppress InvalidOperand */
            $this->verdict->error = 'CleanTalk moderate server error: ' . $this->cleantalk_response->error;
            return $this->beforeReturnVerdict();
        }

        $this->applyCloudVerdict();

        return $this->beforeReturnVerdict();
    }

    /**
     * Apply the cloud response as the final verdict.
     */
    private function applyCloudVerdict()
    {
        $this->verdict->allow = $this->cleantalk_response->allow;
        $this->verdict->comment = $this->cleantalk_response->comment;
        $this->verdict->request_link = !empty($this->cleantalk_response->id)
            ? 'https://cleantalk.org/my/show_requests?request_id=' . $this->cleantalk_response->id
            : null
        ;
        $this->verdict->offline = false;
        $this->offline_reason = null;
    }

    /**
     * ------------ Improvement suggestions feature ------------
     */

    /**
     * Set suggestions for improving the data quality.
     */
    private function setImprovementSuggestions()
    {
        $this->setOfflineImprovementSuggestions();

        if ( $this->cleantalk_response instanceof CleantalkResponse ) {
            if (empty($this->cleantalk_response->comment)) {
                $this->setImprovementSuggestion(
                    'critical',
                    'Something is wrong with connection to the CleanTalk server ' . static::MODERATE_URL,
                    'getCleanTalkResponse()'
                );
                return;
            }
            if ($this->cleantalk_response->error) {
                $this->setImprovementSuggestion(
                    'critical',
                    'Please, check the error message from the CleanTalk server',
                    'getCleanTalkResponse()'
                );
                return;
            }
            if ($this->cleantalk_response->account_status !== 1) {
                $this->setImprovementSuggestion(
                    'critical',
                    'Something wrong with your CleanTalk license, visit your CleanTalk dashboard to check the license status',
                    'getCleanTalkResponse()'
                );
                return;
            }
        }

        if (!empty($this->verdict->error)) {
            $this->setImprovementSuggestion('critical', 'Error occurred due the CleanTalk check: ' . $this->verdict->error);
        }

        if (empty($this->ip)) {
            $fluid_method = 'setIP';
            $stack = !$this->fluidCallExist($fluid_method)
                ? "interface method ->$fluid_method() has not been called"
                : "interface method ->$fluid_method() has been called, but provided var is invalid or automatic IP get has failed";
            $this->setImprovementSuggestion(
                'average',
                'Please, provide the visitor IP address to improve check quality.',
                $stack
            );
        }

        if (empty($this->event_token)) {
            $fluid_method = 'setEventToken';
            $stack = !$this->fluidCallExist($fluid_method)
                ? "interface method ->$fluid_method() has not been called, make sure the form data contains the field " . static::EVENT_TOKEN_FIELD_NAME
                : "interface method ->$fluid_method() has been called, but provided var is invalid";
            $common_token_message = 'Event token is not provided. Most likely the visitor has JavaScript disabled.';
            $this->setImprovementSuggestion('critical', $common_token_message, $stack);

            $fluid_method = 'setDoBlockNoJSVisitor';
            if ($this->fluidCallExist($fluid_method)) {
                $stack = "seen the call ->$fluid_method()";
                $common_token_message .= ' All the visitors without token are BLOCKED due the current setting to block users without JS.';
            } else {
                $stack = "interface method ->$fluid_method() has not been called";
                $common_token_message .= ' All the visitors without token are PASSED due the current setting to pass users without JS.';
            }
            $this->setImprovementSuggestion('critical', $common_token_message, $stack);
        }

        if (empty($this->access_key)) {
            $this->setImprovementSuggestion(
                'critical',
                'Please, provide the access key via constructor call ' . __CLASS__ . '()',
                'construct()'
            );
        }

        if (empty($this->email)) {
            $fluid_method = 'setEmail';
            $stack = !$this->fluidCallExist($fluid_method)
                ? "interface method ->$fluid_method() has not been called"
                : "interface method ->$fluid_method() has been called, but provided var is invalid";
            $this->setImprovementSuggestion(
                'average',
                'Please, provide the email field content to improve check quality.',
                $stack
            );
        }

        if (empty($this->nickname)) {
            $fluid_method = 'setNickName';
            $stack = !$this->fluidCallExist($fluid_method)
                ? "interface method ->$fluid_method() has not been called"
                : "interface method ->$fluid_method() has been called, but provided var is invalid";
            $this->setImprovementSuggestion(
                'average',
                'Please, provide the nickname field content to improve check quality.',
                $stack
            );
        }

        if (empty($this->message)) {
            if ($this->fluidCallExist('useContactFormCheck')) {
                if ($this->fluidCallExist('setMessage')) {
                    $stack = 'seen the call ->setMessage(), but provided value is invalid';
                } else {
                    $stack = 'seen the call ->useContactFormCheck(), but interface method ->setMessage() has not been called';
                }
                $this->setImprovementSuggestion(
                    'average',
                    'Please, provide the message field to improve check quality.',
                    $stack
                );
            }
        }
    }

    /**
     * Set an improvement suggestion.
     *
     * @param string $level Severity level of the suggestion
     * @param string $message Suggestion message
     * @param string|null $stack Call stack information
     */
    private function setImprovementSuggestion($level, $message, $stack = null)
    {
        $this->improvement_suggestions[$level][] = array('stack' => $stack, 'message' => $message);
    }

    /**
     * Set suggestions related to the offline protection.
     */
    private function setOfflineImprovementSuggestions()
    {
        if (!$this->isOfflineProtectionConfigured() && !$this->isForcedOfflineMode()) {
            $this->setImprovementSuggestion(
                'average',
                'The offline protection is not configured, so every request is passed through while the moderate server is unreachable. Please, define the CLEANTALK_SALT and CLEANTALK_ACCOUNT_EMAIL constants and print getFrontendHTMLCode() with the access key on the page with the form.',
                'isOfflineProtectionConfigured()'
            );
            return;
        }

        if (static::getJsCheckScriptUrl() === null) {
            $this->setImprovementSuggestion(
                'critical',
                'The ' . static::JS_CHECK_SCRIPT_NAME . ' file is not reachable from the web, so every visitor will be blocked while the moderate server is down. Please, define the CLEANTALK_JS_URL constant with the public URL of the library js directory.',
                'getJsCheckScriptUrl()'
            );
        }

        if ($this->offline_reason === null) {
            return;
        }

        $this->setImprovementSuggestion(
            'critical',
            'The verdict has been made locally. ' . $this->offline_reason,
            'applyOfflineVerdict()'
        );

        if (!$this->isJsCheckPassed()) {
            $this->setImprovementSuggestion(
                'critical',
                'The ' . static::JS_CHECK_COOKIE_NAME . ' cookie is missing or does not match, so the request has been BLOCKED. Make sure getFrontendHTMLCode() is called with the same access key on the page with the form.',
                'isJsCheckPassed()'
            );
        }
    }

    /**
     * Get the improvement suggestions.
     *
     * @return array Improvement suggestions
     */
    private function getImprovementSuggestions()
    {
        if (empty($this->improvement_suggestions)) {
            return array('Everything looks well!');
        }
        ksort($this->improvement_suggestions, SORT_STRING);
        return $this->improvement_suggestions;
    }

    /**
     * Add a method to the fluid call stack.
     *
     * @param string $method Method name
     */
    private function fluidCallStack($method)
    {
        $this->fluid_call_stack[] = $method;
    }

    /**
     * Check if a method exists in the fluid call stack.
     *
     * @param string $method Method name
     * @return bool True if the method exists in the stack, false otherwise
     */
    private function fluidCallExist($method)
    {
        return in_array($method, $this->fluid_call_stack);
    }

    /**
     * Get the suggestions for improving the data quality.
     * @param $return_as_json
     *
     * @return false|string
     */
    public function whatsWrong($return_as_json = false)
    {
        $array = array(
            'suggestions' => $this->getImprovementSuggestions(),
            'request_data' => $this->getCleanTalkRequestData(),
            'verdict' => $this->verdict instanceof CleantalkVerdict ? $this->verdict->getArray() : null,
        );

        if (empty($array['verdict'])) {
            $array['verdict'] = 'Verdict is not processed. Maybe you forgot to call ->getVerdict() method before';
        }

        if ($return_as_json) {
            return @json_encode($array);
        }

            $suggestions = var_export($array['suggestions'], true);
            $data  = var_export($array['request_data'], true);
            $verdict = var_export($array['verdict'], true);
        echo "<div>Suggestions<pre>$suggestions</pre></div>";
        echo "<div>Request Data<pre>$data</pre></div>";
        echo "<div>Verdict<pre>$verdict</pre></div>";
        return '';
    }
}
