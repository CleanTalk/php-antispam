<?php

use CleanTalk\HTTP\Request;
use CleanTalk\HTTP\Response;

class RequestTest extends \PHPUnit\Framework\TestCase
{
    public function testStringOptionsAreConvertedToTheirValues()
    {
        $options = $this->getSentOptions(array(
            'user-agent' => 'TestAgent/1.0',
            'headers' => array('X-Test: 1'),
            'sslcertificates' => '/path/to/ca.pem',
        ));

        $this->assertSame('TestAgent/1.0', $options[CURLOPT_USERAGENT]);
        $this->assertSame(array('X-Test: 1'), $options[CURLOPT_HTTPHEADER]);
        $this->assertSame('/path/to/ca.pem', $options[CURLOPT_CAINFO]);
    }

    public function testDisabledSslVerifyIsRemovedFromOptions()
    {
        $options = $this->getSentOptions(array('sslverify' => false));

        $this->assertArrayNotHasKey('sslverify', $options);
        $this->assertFalse($options[CURLOPT_SSL_VERIFYPEER]);
    }

    private function getSentOptions($options)
    {
        $request = new class extends Request {
            public $sentOptions;

            protected function requestSingle()
            {
                $this->sentOptions = $this->options;

                return new Response('', array());
            }
        };
        $request->setUrl('https://example.invalid/')->setOptions($options)->request();

        return $request->sentOptions;
    }
}
