<?php

use CleanTalk\HTTP\Helper;

class HelperTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @dataProvider validCidrProvider
     */
    public function testCidrValidateAcceptsValidCidr($cidr)
    {
        $this->assertTrue(Helper::cidrValidate($cidr));
    }

    public function validCidrProvider()
    {
        return array(
            array('192.0.2.0/0'),
            array('192.0.2.0/24'),
            array('192.0.2.1/32'),
            array('2001:db8::/0'),
            array('2001:db8::/64'),
            array('2001:db8::1/128'),
        );
    }

    /**
     * @dataProvider invalidCidrProvider
     */
    public function testCidrValidateRejectsInvalidCidr($cidr)
    {
        $this->assertFalse(Helper::cidrValidate($cidr));
    }

    public function invalidCidrProvider()
    {
        return array(
            array('192.0.2.0'),
            array('192.0.2.0/'),
            array('192.0.2.0/33'),
            array('192.0.2.0/99'),
            array('192.0.2.0/-1'),
            array('192.0.2.0/24junk'),
            array('192.0.2.0/ 24'),
            array("192.0.2.0/24\n"),
            array('192.0.2.0/24/8'),
            array('2001:db8::/129'),
            array('2001:db8::/999'),
            array('2001:db8::/1280'),
            array('not-an-ip/24'),
        );
    }

    /**
     * @dataProvider ipV6NormalizeProvider
     */
    public function testIpV6Normalize($ip, $expected)
    {
        $this->assertSame($expected, Helper::ipV6Normalize($ip));
    }

    public function ipV6NormalizeProvider()
    {
        return array(
            array('::ffff:192.0.2.128', '0:0:0:0:0:ffff:c000:280'),
            array('::ffff:10.0.0.1', '0:0:0:0:0:ffff:a00:1'),
            array('::ffff:0.0.0.1', '0:0:0:0:0:ffff:0:1'),
            array('::ffff:255.255.255.255', '0:0:0:0:0:ffff:ffff:ffff'),
            array('2001:db8::1', '2001:db8:0:0:0:0:0:1'),
            array('::1', '0:0:0:0:0:0:0:1'),
        );
    }

    /**
     * @dataProvider mappedIpIsPrivateNetworkProvider
     */
    public function testIpIsPrivateNetworkWithNormalizedMappedAddress($ip, $expected)
    {
        $this->assertSame($expected, Helper::ipIsPrivateNetwork(Helper::ipV6Normalize($ip), 'v6'));
    }

    public function mappedIpIsPrivateNetworkProvider()
    {
        return array(
            array('::ffff:127.0.0.1', true),
            array('::1', true),
            array('::ffff:8.8.0.1', false),
            array('::ffff:192.0.2.128', false),
          );
    }

    /**
     * @dataProvider ipV6ReduceProvider
     */
    public function testIpV6Reduce($ip, $expected)
    {
        $this->assertSame($expected, Helper::ipV6Reduce($ip));
    }

    public function ipV6ReduceProvider()
    {
        return array(
            array('2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1'),
            array('2001:db8:0:0:1:0:0:0', '2001:db8:0:0:1::'),
            array('1:0:2:0:3:0:4:0', '1:0:2:0:3:0:4:0'),
            array('2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'),
            array('0:0:0:0:0:0:0:1', '::1'),
            array('0:0:0:0:0:0:0:0', '::'),
            array('2001:db8::1', '2001:db8::1'),
            array('2001:0:0::1', '2001::1'),
        );
    }
}
