/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;

public class TestConstantTime {

    @Test
    public void testStringEqual() {
        Assert.assertTrue(ConstantTime.equals("RIGHTSECRET", "RIGHTSECRET", false));
        Assert.assertTrue(ConstantTime.equals(new String("abc"), new String("abc"), false));
    }


    @Test
    public void testStringSameInstance() {
        String s = "secret";
        Assert.assertTrue(ConstantTime.equals(s, s, false));
    }


    @Test
    public void testStringDifferent() {
        Assert.assertFalse(ConstantTime.equals("RIGHTSECRET", "WRONGSECRET", false));
        // Differ only in the first character
        Assert.assertFalse(ConstantTime.equals("XIGHTSECRET", "RIGHTSECRET", false));
        // Differ only in the last character
        Assert.assertFalse(ConstantTime.equals("RIGHTSECREX", "RIGHTSECRET", false));
    }


    @Test
    public void testStringDifferentLength() {
        // Prefix of the expected value
        Assert.assertFalse(ConstantTime.equals("RIGHTSECRE", "RIGHTSECRET", false));
        Assert.assertFalse(ConstantTime.equals("RIGHTSECRET", "RIGHTSECRE", false));
        // Expected value followed by extra characters
        Assert.assertFalse(ConstantTime.equals("RIGHTSECRETX", "RIGHTSECRET", false));
        Assert.assertFalse(ConstantTime.equals("RIGHTSECRET", "RIGHTSECRETX", false));
        // Longer value whose extra characters equal the first character of the shorter one
        Assert.assertFalse(ConstantTime.equals("aaa", "a", false));
        Assert.assertFalse(ConstantTime.equals("a", "aaa", false));
    }


    @Test
    public void testStringEmpty() {
        Assert.assertTrue(ConstantTime.equals("", "", false));
        Assert.assertFalse(ConstantTime.equals("", "a", false));
        Assert.assertFalse(ConstantTime.equals("a", "", false));
    }


    @Test
    public void testStringNull() {
        Assert.assertTrue(ConstantTime.equals((String) null, (String) null, false));
        Assert.assertFalse(ConstantTime.equals(null, "a", false));
        Assert.assertFalse(ConstantTime.equals("a", null, false));
        Assert.assertFalse(ConstantTime.equals(null, "", false));
        Assert.assertFalse(ConstantTime.equals("", null, false));
    }


    @Test
    public void testStringIgnoreCase() {
        Assert.assertTrue(ConstantTime.equals("RightSecret", "rIGHTsECRET", true));
        Assert.assertFalse(ConstantTime.equals("RightSecret", "rIGHTsECRET", false));
        Assert.assertFalse(ConstantTime.equals("RightSecret", "WrongSecret", true));
        Assert.assertFalse(ConstantTime.equals("RightSecre", "rightsecret", true));
    }


    @Test
    public void testByteArrayEqual() {
        Assert.assertTrue(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }));
        Assert.assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
    }


    @Test
    public void testByteArrayDifferent() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 4 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 0, 2, 3 }, new byte[] { 1, 2, 3 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2 }, new byte[] { 1, 2, 3 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, null));
        Assert.assertFalse(ConstantTime.equals(null, new byte[] { 1, 2, 3 }));
    }


    @Test
    public void testByteChunkEqual() {
        Assert.assertTrue(ConstantTime.equals(createByteChunk("RIGHTSECRET"), "RIGHTSECRET"));
    }


    @Test
    public void testByteChunkDifferent() {
        Assert.assertFalse(ConstantTime.equals(createByteChunk("WRONGSECRET"), "RIGHTSECRET"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("XIGHTSECRET"), "RIGHTSECRET"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("RIGHTSECREX"), "RIGHTSECRET"));
        // Comparison is case sensitive
        Assert.assertFalse(ConstantTime.equals(createByteChunk("rightsecret"), "RIGHTSECRET"));
    }


    @Test
    public void testByteChunkDifferentLength() {
        // Prefix of the expected value
        Assert.assertFalse(ConstantTime.equals(createByteChunk("RIGHTSECRE"), "RIGHTSECRET"));
        // Expected value followed by extra characters
        Assert.assertFalse(ConstantTime.equals(createByteChunk("RIGHTSECRETX"), "RIGHTSECRET"));
        // Longer value whose extra bytes equal the first character of the String
        Assert.assertFalse(ConstantTime.equals(createByteChunk("aaa"), "a"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("a"), "aaa"));
    }


    @Test
    public void testByteChunkEmpty() {
        Assert.assertTrue(ConstantTime.equals(createByteChunk(""), ""));
        Assert.assertTrue(ConstantTime.equals(new ByteChunk(), ""));
        Assert.assertFalse(ConstantTime.equals(createByteChunk(""), "a"));
        Assert.assertFalse(ConstantTime.equals(new ByteChunk(), "a"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("a"), ""));
    }


    @Test
    public void testByteChunkNull() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, (String) null));
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, "a"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("a"), (String) null));
    }


    @Test
    public void testByteChunkWithOffsetWrongValue() {
        // The backing array starts with the expected value but the chunk itself (at a non-zero offset) holds a
        // different value. Only the bytes in the chunk may be compared.
        byte[] buf = "RIGHTSECRETWRONGSECRET".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 11, 11);
        Assert.assertEquals(11, bc.getStart());
        Assert.assertFalse(ConstantTime.equals(bc, "RIGHTSECRET"));
        Assert.assertTrue(ConstantTime.equals(bc, "WRONGSECRET"));
    }


    @Test
    public void testByteChunkWithOffsetRightValue() {
        // The chunk (at a non-zero offset) holds the expected value while the start of the backing array does not
        byte[] buf = "XXXXRIGHTSECRETYYYY".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 4, 11);
        Assert.assertEquals(4, bc.getStart());
        Assert.assertTrue(ConstantTime.equals(bc, "RIGHTSECRET"));
        // Bytes outside the chunk must not be considered
        Assert.assertFalse(ConstantTime.equals(bc, "XXXXRIGHTSECRET"));
        Assert.assertFalse(ConstantTime.equals(bc, "RIGHTSECRETYYYY"));
    }


    @Test
    public void testByteChunkHighByte() {
        // Bytes with the high bit set must be compared as unsigned values (ISO-8859-1)
        String s = "A" + (char) 0x00E9 + "B";
        ByteChunk bc = new ByteChunk();
        bc.setBytes(new byte[] { 'A', (byte) 0xE9, 'B' }, 0, 3);
        Assert.assertTrue(ConstantTime.equals(bc, s));

        // A character outside the single byte range must not match its low byte
        String wide = "A" + (char) 0x01E9 + "B";
        Assert.assertFalse(ConstantTime.equals(bc, wide));

        // A different high-bit character must not match
        String other = "A" + (char) 0x00E8 + "B";
        Assert.assertFalse(ConstantTime.equals(bc, other));
    }


    private static ByteChunk createByteChunk(String s) {
        byte[] b = s.getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(b, 0, b.length);
        return bc;
    }
}
