import { describe, expect, it } from "vitest";
import { audit } from "../engine.js";
import {
  validateAbaRouting,
  validateCanadianSin,
  validateFrenchNir,
  validateMexicanRfc,
  validateUkNino,
} from "./pii.js";

describe("International PII Validators", () => {
  describe("validateFrenchNir (Numéro de Sécurité Sociale)", () => {
    it("validates authentic French NIR identifiers with Modulo-97 checksum", () => {
      // 1851275108042 % 97 = 18 -> 97 - 18 = 79
      expect(validateFrenchNir("1 85 12 75 108 042 79")).toBe(true);
      expect(validateFrenchNir("185127510804279")).toBe(true);

      // Female birth (2), 2940375120005 % 97 = 6 -> 97 - 6 = 91
      expect(validateFrenchNir("2 94 03 75 120 005 91")).toBe(true);
      expect(validateFrenchNir("2-94-03-75-120-005-91")).toBe(true);
    });

    it("handles Corsican departments (2A -> 19, 2B -> 18)", () => {
      // 1 85 12 2A 108 042 -> replaced 2A with 19 -> 1851219108042 % 97 = 58 -> 97 - 58 = 39
      expect(validateFrenchNir("1 85 12 2A 108 042 39")).toBe(true);
      expect(validateFrenchNir("185122A10804239")).toBe(true);

      // 1 85 12 2B 108 042 -> replaced 2B with 18 -> 1851218108042 % 97 = 31 -> 97 - 31 = 66
      expect(validateFrenchNir("1 85 12 2B 108 042 66")).toBe(true);
    });

    it("rejects invalid NIRs with corrupted checksums or invalid gender/length", () => {
      // Bad checksum
      expect(validateFrenchNir("1 85 12 75 108 042 80")).toBe(false);
      // Bad gender digit
      expect(validateFrenchNir("3 85 12 75 108 042 79")).toBe(false);
      // Incomplete or non-numeric
      expect(validateFrenchNir("1851275108042")).toBe(false);
      expect(validateFrenchNir("invalid-text-nir")).toBe(false);
    });

    it("audits French NIR in text under PII010", () => {
      const res = audit("Patient NIR de sécurité sociale: 1 85 12 75 108 042 79 pour le dossier médical.", {
        target: "prompt",
      });
      expect(res.ok).toBe(false);
      const finding = res.findings.find((f) => f.ruleId === "PII010");
      expect(finding).toBeDefined();
      expect(finding?.severity).toBe("high");
      expect(finding?.category).toBe("pii");
    });
  });

  describe("validateUkNino (UK National Insurance Number)", () => {
    it("validates authentic UK NINO formats across suffix variations", () => {
      expect(validateUkNino("JH 12 34 56 A")).toBe(true);
      expect(validateUkNino("JH123456A")).toBe(true);
      expect(validateUkNino("RN 98 76 54 C")).toBe(true);
      expect(validateUkNino("AB 12 34 56 D")).toBe(true);
      expect(validateUkNino("ab-12-34-56-d")).toBe(true);
    });

    it("rejects disallowed prefix pairs (BG, GB, KN, NK, NT, TN, ZZ)", () => {
      expect(validateUkNino("BG 12 34 56 A")).toBe(false);
      expect(validateUkNino("GB 12 34 56 B")).toBe(false);
      expect(validateUkNino("KN 12 34 56 C")).toBe(false);
      expect(validateUkNino("NK 12 34 56 D")).toBe(false);
      expect(validateUkNino("NT 12 34 56 A")).toBe(false);
      expect(validateUkNino("TN 12 34 56 B")).toBe(false);
      expect(validateUkNino("ZZ 12 34 56 C")).toBe(false);
    });

    it("rejects disallowed single characters (D, F, I, Q, U, V in first position)", () => {
      expect(validateUkNino("QA 12 34 56 A")).toBe(false);
      expect(validateUkNino("DA 12 34 56 B")).toBe(false);
      expect(validateUkNino("FA 12 34 56 C")).toBe(false);
      expect(validateUkNino("IA 12 34 56 D")).toBe(false);
      expect(validateUkNino("UA 12 34 56 A")).toBe(false);
      expect(validateUkNino("VA 12 34 56 B")).toBe(false);
    });

    it("audits UK NINO in text under PII011", () => {
      const res = audit("Candidate National Insurance Number is RN 98 76 54 C submitted yesterday.", {
        target: "prompt",
      });
      expect(res.ok).toBe(false);
      const finding = res.findings.find((f) => f.ruleId === "PII011");
      expect(finding).toBeDefined();
      expect(finding?.severity).toBe("high");
    });
  });

  describe("validateAbaRouting (US Bank Transit Routing Number)", () => {
    it("validates official Federal Reserve routing numbers with 3-7-1 Modulo-10 checksum", () => {
      // Chase Bank
      expect(validateAbaRouting("021000021")).toBe(true);
      // Bank of America
      expect(validateAbaRouting("121000358")).toBe(true);
      // Federal Reserve Bank of Chicago
      expect(validateAbaRouting("071000013")).toBe(true);
    });

    it("rejects routing numbers with corrupt checksums or invalid prefixes", () => {
      // Checksum off by 1
      expect(validateAbaRouting("021000022")).toBe(false);
      expect(validateAbaRouting("121000359")).toBe(false);
      // Invalid Federal Reserve prefix range
      expect(validateAbaRouting("990000001")).toBe(false);
      expect(validateAbaRouting("001000021")).toBe(false);
      // Non 9-digits
      expect(validateAbaRouting("12100035")).toBe(false);
      expect(validateAbaRouting("1210003589")).toBe(false);
    });

    it("audits US ABA routing number under PII012", () => {
      const res = audit("Wire funds to wire routing number: 021000021 for client account.", {
        target: "prompt",
      });
      expect(res.ok).toBe(false);
      const finding = res.findings.find((f) => f.ruleId === "PII012");
      expect(finding).toBeDefined();
      expect(finding?.severity).toBe("high");
    });
  });

  describe("validateCanadianSin & validateMexicanRfc (PII013 & PII014)", () => {
    it("validates Canadian SIN using Luhn and prefix rules (PII013)", () => {
      // 046-454-286 is invalid prefix 0; 130-692-544 -> check Luhn: 1,6,0,12(3),9,4,5,8,4 -> sum=40 -> valid!
      expect(validateCanadianSin("130-692-544")).toBe(true);
      expect(validateCanadianSin("130692545")).toBe(false);
      expect(validateCanadianSin("046-454-286")).toBe(false);
      expect(validateCanadianSin("800-000-002")).toBe(false);

      const res = audit("Employee SIN: 130-692-544 attached.", { target: "prompt" });
      expect(res.findings.some((f) => f.ruleId === "PII013")).toBe(true);
    });

    it("validates Mexican RFC Persona Fisica and Persona Moral formats (PII014)", () => {
      expect(validateMexicanRfc("GODE561231GR8")).toBe(true);
      expect(validateMexicanRfc("ABC010228XY1")).toBe(true);
      expect(validateMexicanRfc("GODE561331GR8")).toBe(false); // month 13
      expect(validateMexicanRfc("GODE560230GR8")).toBe(false); // Feb 30

      const res = audit("Emitir factura al RFC GODE561231GR8 hoy.", { target: "output" });
      expect(res.findings.some((f) => f.ruleId === "PII014")).toBe(true);
    });
  });
});
