<?php

use CleanTalk\CleantalkAntispam;

class CleantalkTest extends \PHPUnit\Framework\TestCase
{
    public static function setUpBeforeClass(): void
    {
        // Forced offline mode prepares the request data without calling the cloud.
        if (!defined('CLEANTALK_OFFLINE_MODE')) {
            define('CLEANTALK_OFFLINE_MODE', true);
        }
        $_SERVER['REMOTE_ADDR'] = '10.0.0.1';
        $_SERVER['HTTP_REFERER'] = 'https://referrer.example';
    }

    private function getRequestData(CleantalkAntispam $cleantalk)
    {
        $cleantalk->handle();
        return $cleantalk->getCleanTalkRequestData();
    }

    public function testAdditionalBehaviourSignalsAreSent()
    {
        $data = $this->getRequestData(
            (new CleantalkAntispam('key'))
                ->setSubmitTime('15')
                ->setHoneypotField(true)
                ->setSenderInfo(array('has_scrolled' => 1))
        );

        $this->assertSame(15, $data->submit_time);
        $this->assertSame(1, $data->honeypot_field);
        $this->assertSame(
            array('REFFERRER' => 'https://referrer.example', 'has_scrolled' => 1),
            json_decode($data->sender_info, true)
        );
    }

    public function testNegativeFractionalSubmitTimeIsIgnored()
    {
        $data = $this->getRequestData((new CleantalkAntispam('key'))->setSubmitTime('-0.5'));

        $this->assertObjectNotHasAttribute('submit_time', $data);
    }

    public function testInvalidBehaviourSignalsAreIgnored()
    {
        $data = $this->getRequestData(
            (new CleantalkAntispam('key'))
                ->setSubmitTime(-1)
                ->setHoneypotField(5)
                ->setSenderInfo('has_scrolled')
        );

        $this->assertObjectNotHasAttribute('submit_time', $data);
        $this->assertObjectNotHasAttribute('honeypot_field', $data);
        $this->assertSame(
            array('REFFERRER' => 'https://referrer.example'),
            json_decode($data->sender_info, true)
        );
    }
}
