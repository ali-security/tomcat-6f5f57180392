/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.realm;

import java.security.Principal;
import java.util.Locale;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.TesterMapRealm;
import org.apache.tomcat.unittest.TesterContext;

public class TestLockoutRealm {

    private static final String USER_NAME = "user";
    private static final String PASSWORD = "password";
    private static final String SHARP_S = String.valueOf((char) 0x00DF);
    private static final String CAPITAL_SHARP_S = String.valueOf((char) 0x1E9E);
    private static final String SMALL_MU = String.valueOf((char) 0x03BC);
    private static final String SMALL_ALPHA = String.valueOf((char) 0x03B1);
    private static final String SMALL_FINAL_SIGMA = String.valueOf((char) 0x03C2);
    private static final String SMALL_SIGMA = String.valueOf((char) 0x03C3);
    private static final String CAPITAL_MU = String.valueOf((char) 0x039C);
    private static final String CAPITAL_ALPHA = String.valueOf((char) 0x0391);
    private static final String CAPITAL_SIGMA = String.valueOf((char) 0x03A3);

    private LockOutRealm realm;


    @Before
    public void init() throws Exception {
        Context context = new TesterContext();
        TesterMapRealm tmr = new TesterMapRealm();
        tmr.setContainer(context);
        MessageDigestCredentialHandler ch = new MessageDigestCredentialHandler();
        tmr.setCredentialHandler(ch);
        tmr.addUser(USER_NAME, PASSWORD);
        tmr.start();

        realm = new LockOutRealm();
        realm.setContainer(context);
        realm.addRealm(tmr);
        realm.setFailureCount(2);
        realm.start();
    }


    @Test
    public void testLockoutAfterFailure() {
        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveDefault() {
        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveFalse() {
        realm.setCaseSensitive(false);

        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testLockoutAfterFailureCaseSensitiveTrue() {
        realm.setCaseSensitive(true);

        Principal p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME.toUpperCase(Locale.ENGLISH), "wrong");
        // Should not be locked yet
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNotNull(p);

        p = realm.authenticate(USER_NAME, "wrong");
        p = realm.authenticate(USER_NAME, "wrong");

        // Both should be locked now
        p = realm.authenticate(USER_NAME, PASSWORD);
        Assert.assertNull(p);
    }


    @Test
    public void testCaseFoldSharpS() {
        realm.authenticate("stra" + SHARP_S + "e", "wrong");
        realm.authenticate("STRASSE", "wrong");
        Assert.assertTrue(realm.isLocked("strasse"));
        Assert.assertTrue(realm.isLocked("STRA" + CAPITAL_SHARP_S + "E"));
        Assert.assertTrue(realm.isLocked("stra" + SHARP_S + "e"));
    }


    @Test
    public void testCaseFoldCapitalSharpS() {
        realm.authenticate("STRA" + CAPITAL_SHARP_S + "E", "wrong");
        realm.authenticate("strasse", "wrong");
        Assert.assertTrue(realm.isLocked("stra" + SHARP_S + "e"));
    }


    @Test
    public void testCaseFoldFinalSigma() {
        // Lower case final sigma, lower case sigma and upper case sigma are the same
        realm.authenticate("" + SMALL_MU + SMALL_ALPHA + SMALL_FINAL_SIGMA, "wrong");
        realm.authenticate("" + SMALL_MU + SMALL_ALPHA + SMALL_SIGMA, "wrong");
        Assert.assertTrue(realm.isLocked("" + CAPITAL_MU + CAPITAL_ALPHA + CAPITAL_SIGMA));
    }


    @Test
    public void testCaseFoldAscii() {
        realm.authenticate("MyUser", "wrong");
        realm.authenticate("mYuSER", "wrong");
        Assert.assertTrue(realm.isLocked("myuser"));
    }


    @Test
    public void testCaseFoldNotAppliedWhenCaseSensitive() {
        realm.setCaseSensitive(true);
        realm.authenticate("stra" + SHARP_S + "e", "wrong");
        realm.authenticate("strasse", "wrong");
        Assert.assertFalse(realm.isLocked("strasse"));
        Assert.assertFalse(realm.isLocked("stra" + SHARP_S + "e"));
    }
}
