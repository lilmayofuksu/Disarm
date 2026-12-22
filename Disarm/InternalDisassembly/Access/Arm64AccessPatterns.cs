namespace Disarm.InternalDisassembly;

/// <summary>
/// The access pattern of every mnemonic that doesn't just write its first operand and read the others.
/// <br/>
/// What shows in the operands isn't listed here: merging predicates, elements, ZA slices, and registers that are written twice in the text.
/// </summary>
internal static class Arm64AccessPatterns
{
    public static Arm64AccessPattern Get(Arm64Mnemonic mnemonic)
    {
        switch (mnemonic)
        {
            //Inserting into a general register
            case Arm64Mnemonic.MOVK or Arm64Mnemonic.BFM or Arm64Mnemonic.BFI or Arm64Mnemonic.BFXIL or Arm64Mnemonic.BFC:
            //Pointer authentication codes and allocation tags are bits of the pointer
            case Arm64Mnemonic.PACIA or Arm64Mnemonic.PACIZA or Arm64Mnemonic.PACIB or Arm64Mnemonic.PACIZB:
            case Arm64Mnemonic.PACDA or Arm64Mnemonic.PACDZA or Arm64Mnemonic.PACDB or Arm64Mnemonic.PACDZB:
            case Arm64Mnemonic.AUTIA or Arm64Mnemonic.AUTIZA or Arm64Mnemonic.AUTIB or Arm64Mnemonic.AUTIZB:
            case Arm64Mnemonic.AUTDA or Arm64Mnemonic.AUTDZA or Arm64Mnemonic.AUTDB or Arm64Mnemonic.AUTDZB:
            case Arm64Mnemonic.XPACI or Arm64Mnemonic.XPACD or Arm64Mnemonic.LDG:
            //Clears the bits of the features that are enabled
            case Arm64Mnemonic.CHKFEAT:
            //Adding to or subtracting from a register
            case Arm64Mnemonic.INCB or Arm64Mnemonic.INCH or Arm64Mnemonic.INCW or Arm64Mnemonic.INCD or Arm64Mnemonic.INCP:
            case Arm64Mnemonic.DECB or Arm64Mnemonic.DECH or Arm64Mnemonic.DECW or Arm64Mnemonic.DECD or Arm64Mnemonic.DECP:
            case Arm64Mnemonic.SQINCB or Arm64Mnemonic.SQINCH or Arm64Mnemonic.SQINCW or Arm64Mnemonic.SQINCD or Arm64Mnemonic.SQINCP:
            case Arm64Mnemonic.SQDECB or Arm64Mnemonic.SQDECH or Arm64Mnemonic.SQDECW or Arm64Mnemonic.SQDECD or Arm64Mnemonic.SQDECP:
            case Arm64Mnemonic.UQINCB or Arm64Mnemonic.UQINCH or Arm64Mnemonic.UQINCW or Arm64Mnemonic.UQINCD or Arm64Mnemonic.UQINCP:
            case Arm64Mnemonic.UQDECB or Arm64Mnemonic.UQDECH or Arm64Mnemonic.UQDECW or Arm64Mnemonic.UQDECD or Arm64Mnemonic.UQDECP:
            case Arm64Mnemonic.SUQADD or Arm64Mnemonic.USQADD:
            //Accumulating integers
            case Arm64Mnemonic.MLA or Arm64Mnemonic.MLS or Arm64Mnemonic.CMLA or Arm64Mnemonic.SQRDCMLAH or Arm64Mnemonic.SQRDMLAH or Arm64Mnemonic.SQRDMLSH:
            case Arm64Mnemonic.SMLAL or Arm64Mnemonic.SMLAL2 or Arm64Mnemonic.SMLALB or Arm64Mnemonic.SMLALT:
            case Arm64Mnemonic.SMLSL or Arm64Mnemonic.SMLSL2 or Arm64Mnemonic.SMLSLB or Arm64Mnemonic.SMLSLT:
            case Arm64Mnemonic.UMLAL or Arm64Mnemonic.UMLAL2 or Arm64Mnemonic.UMLALB or Arm64Mnemonic.UMLALT:
            case Arm64Mnemonic.UMLSL or Arm64Mnemonic.UMLSL2 or Arm64Mnemonic.UMLSLB or Arm64Mnemonic.UMLSLT:
            case Arm64Mnemonic.SQDMLAL or Arm64Mnemonic.SQDMLAL2 or Arm64Mnemonic.SQDMLALB or Arm64Mnemonic.SQDMLALT or Arm64Mnemonic.SQDMLALBT:
            case Arm64Mnemonic.SQDMLSL or Arm64Mnemonic.SQDMLSL2 or Arm64Mnemonic.SQDMLSLB or Arm64Mnemonic.SQDMLSLT or Arm64Mnemonic.SQDMLSLBT:
            case Arm64Mnemonic.SABA or Arm64Mnemonic.SABAL or Arm64Mnemonic.SABAL2 or Arm64Mnemonic.SABALB or Arm64Mnemonic.SABALT:
            case Arm64Mnemonic.UABA or Arm64Mnemonic.UABAL or Arm64Mnemonic.UABAL2 or Arm64Mnemonic.UABALB or Arm64Mnemonic.UABALT:
            case Arm64Mnemonic.SADALP or Arm64Mnemonic.UADALP or Arm64Mnemonic.ADCLB or Arm64Mnemonic.ADCLT or Arm64Mnemonic.SBCLB or Arm64Mnemonic.SBCLT:
            case Arm64Mnemonic.SDOT or Arm64Mnemonic.UDOT or Arm64Mnemonic.USDOT or Arm64Mnemonic.SUDOT or Arm64Mnemonic.CDOT:
            case Arm64Mnemonic.SMMLA or Arm64Mnemonic.UMMLA or Arm64Mnemonic.USMMLA:
            case Arm64Mnemonic.MLAPT or Arm64Mnemonic.MADPT or Arm64Mnemonic.PMLAL:
            case Arm64Mnemonic.SSRA or Arm64Mnemonic.USRA or Arm64Mnemonic.SRSRA or Arm64Mnemonic.URSRA:
            //Accumulating floating-point numbers
            case Arm64Mnemonic.FMLA or Arm64Mnemonic.FMLAL or Arm64Mnemonic.FMLAL2 or Arm64Mnemonic.FMLALB or Arm64Mnemonic.FMLALT:
            case Arm64Mnemonic.FMLALLBB or Arm64Mnemonic.FMLALLBT or Arm64Mnemonic.FMLALLTB or Arm64Mnemonic.FMLALLTT:
            case Arm64Mnemonic.FMLS or Arm64Mnemonic.FMLSL or Arm64Mnemonic.FMLSL2 or Arm64Mnemonic.FMLSLB or Arm64Mnemonic.FMLSLT:
            case Arm64Mnemonic.BFMLA or Arm64Mnemonic.BFMLALB or Arm64Mnemonic.BFMLALT or Arm64Mnemonic.BFMLS or Arm64Mnemonic.BFMLSLB or Arm64Mnemonic.BFMLSLT:
            case Arm64Mnemonic.FCMLA or Arm64Mnemonic.FDOT or Arm64Mnemonic.BFDOT or Arm64Mnemonic.FMMLA or Arm64Mnemonic.BFMMLA:
            //The value to clamp is in the first operand
            case Arm64Mnemonic.SCLAMP or Arm64Mnemonic.UCLAMP or Arm64Mnemonic.FCLAMP or Arm64Mnemonic.BFCLAMP:
            //Selecting or keeping some of the bits or elements
            case Arm64Mnemonic.BSL or Arm64Mnemonic.BIT or Arm64Mnemonic.BIF or Arm64Mnemonic.SLI or Arm64Mnemonic.SRI:
            case Arm64Mnemonic.TBX or Arm64Mnemonic.TBXQ or Arm64Mnemonic.EORBT or Arm64Mnemonic.EORTB or Arm64Mnemonic.INSR:
            //Narrowing into the upper half
            case Arm64Mnemonic.ADDHN2 or Arm64Mnemonic.SUBHN2 or Arm64Mnemonic.RADDHN2 or Arm64Mnemonic.RSUBHN2:
            case Arm64Mnemonic.SHRN2 or Arm64Mnemonic.RSHRN2 or Arm64Mnemonic.SQSHRN2 or Arm64Mnemonic.SQRSHRN2:
            case Arm64Mnemonic.SQSHRUN2 or Arm64Mnemonic.SQRSHRUN2 or Arm64Mnemonic.UQSHRN2 or Arm64Mnemonic.UQRSHRN2:
            case Arm64Mnemonic.XTN2 or Arm64Mnemonic.SQXTN2 or Arm64Mnemonic.SQXTUN2 or Arm64Mnemonic.UQXTN2:
            case Arm64Mnemonic.FCVTN2 or Arm64Mnemonic.FCVTXN2 or Arm64Mnemonic.BFCVTN2:
            //Narrowing into the odd elements
            case Arm64Mnemonic.ADDHNT or Arm64Mnemonic.SUBHNT or Arm64Mnemonic.RADDHNT or Arm64Mnemonic.RSUBHNT:
            case Arm64Mnemonic.SHRNT or Arm64Mnemonic.RSHRNT or Arm64Mnemonic.SQSHRNT or Arm64Mnemonic.SQRSHRNT:
            case Arm64Mnemonic.SQSHRUNT or Arm64Mnemonic.SQRSHRUNT or Arm64Mnemonic.UQSHRNT or Arm64Mnemonic.UQRSHRNT:
            case Arm64Mnemonic.SQXTNT or Arm64Mnemonic.SQXTUNT or Arm64Mnemonic.UQXTNT:
            case Arm64Mnemonic.FCVTNT or Arm64Mnemonic.FCVTXNT or Arm64Mnemonic.BFCVTNT:
            //The state or a part of the schedule of a cipher or a hash
            case Arm64Mnemonic.AESE or Arm64Mnemonic.AESD or Arm64Mnemonic.SM4E:
            case Arm64Mnemonic.SHA1C or Arm64Mnemonic.SHA1M or Arm64Mnemonic.SHA1P or Arm64Mnemonic.SHA1SU0 or Arm64Mnemonic.SHA1SU1:
            case Arm64Mnemonic.SHA256H or Arm64Mnemonic.SHA256H2 or Arm64Mnemonic.SHA256SU0 or Arm64Mnemonic.SHA256SU1:
            case Arm64Mnemonic.SHA512H or Arm64Mnemonic.SHA512H2 or Arm64Mnemonic.SHA512SU0 or Arm64Mnemonic.SHA512SU1:
            case Arm64Mnemonic.SM3PARTW1 or Arm64Mnemonic.SM3PARTW2:
            case Arm64Mnemonic.SM3TT1A or Arm64Mnemonic.SM3TT1B or Arm64Mnemonic.SM3TT2A or Arm64Mnemonic.SM3TT2B:
                return Arm64AccessPattern.UpdatesFirst;

            case Arm64Mnemonic.MOVAZ:
                return Arm64AccessPattern.ClearsSecond;

            case Arm64Mnemonic.LDP or Arm64Mnemonic.LDPSW or Arm64Mnemonic.LDNP or Arm64Mnemonic.LDXP or Arm64Mnemonic.LDAXP or Arm64Mnemonic.LDIAPP:
            case Arm64Mnemonic.LDTP or Arm64Mnemonic.LDTNP or Arm64Mnemonic.LDAP or Arm64Mnemonic.LDAPP:
            case Arm64Mnemonic.MRRS:
                return Arm64AccessPattern.WritesFirstTwo;

            //Comparisons
            case Arm64Mnemonic.CMP or Arm64Mnemonic.CMN or Arm64Mnemonic.CMPP or Arm64Mnemonic.TST or Arm64Mnemonic.CCMP or Arm64Mnemonic.CCMN:
            case Arm64Mnemonic.FCMP or Arm64Mnemonic.FCMPE or Arm64Mnemonic.FCCMP or Arm64Mnemonic.FCCMPE:
            case Arm64Mnemonic.CTERMEQ or Arm64Mnemonic.CTERMNE or Arm64Mnemonic.PTEST:
            //Moves to the flags and the first fault register
            case Arm64Mnemonic.RMIF or Arm64Mnemonic.SETF8 or Arm64Mnemonic.SETF16 or Arm64Mnemonic.WRFFR:
            //Branches
            case Arm64Mnemonic.CBZ or Arm64Mnemonic.CBNZ or Arm64Mnemonic.TBZ or Arm64Mnemonic.TBNZ:
            case >= Arm64Mnemonic.CBBEQ and <= Arm64Mnemonic.CBNE:
            case Arm64Mnemonic.BR or Arm64Mnemonic.BRAA or Arm64Mnemonic.BRAAZ or Arm64Mnemonic.BRAB or Arm64Mnemonic.BRABZ:
            case Arm64Mnemonic.BLR or Arm64Mnemonic.BLRAA or Arm64Mnemonic.BLRAAZ or Arm64Mnemonic.BLRAB or Arm64Mnemonic.BLRABZ:
            case Arm64Mnemonic.RET or Arm64Mnemonic.RETAASPPCR or Arm64Mnemonic.RETABSPPCR:
            //The address of the instruction that signed the return address
            case Arm64Mnemonic.AUTIASPPCR or Arm64Mnemonic.AUTIBSPPCR:
            //System instructions that start with their register
            case Arm64Mnemonic.WFET or Arm64Mnemonic.WFIT or Arm64Mnemonic.TRCIT or Arm64Mnemonic.GCSPUSHM or Arm64Mnemonic.GCSSS1 or Arm64Mnemonic.APAS:
            //The register describes the operation: addresses, offsets, modes and masks. The results are in AMX's own registers and memory
            case >= Arm64Mnemonic.AMXLDX and <= Arm64Mnemonic.AMXGENLUT:
                return Arm64AccessPattern.ReadsAll;

            case Arm64Mnemonic.ADR:
                return Arm64AccessPattern.ComputesAddress;

            case Arm64Mnemonic.PRFM or Arm64Mnemonic.PRFUM or Arm64Mnemonic.RPRFM:
            case Arm64Mnemonic.PRFB or Arm64Mnemonic.PRFH or Arm64Mnemonic.PRFW or Arm64Mnemonic.PRFD:
                return Arm64AccessPattern.Prefetch;

            case Arm64Mnemonic.STR or Arm64Mnemonic.STRB or Arm64Mnemonic.STRH or Arm64Mnemonic.STP or Arm64Mnemonic.STNP or Arm64Mnemonic.STGP or Arm64Mnemonic.STILP:
            case Arm64Mnemonic.STTP or Arm64Mnemonic.STTNP or Arm64Mnemonic.STLP:
            case Arm64Mnemonic.STUR or Arm64Mnemonic.STURB or Arm64Mnemonic.STURH or Arm64Mnemonic.STTR or Arm64Mnemonic.STTRB or Arm64Mnemonic.STTRH:
            case Arm64Mnemonic.STLR or Arm64Mnemonic.STLRB or Arm64Mnemonic.STLRH or Arm64Mnemonic.STLLR or Arm64Mnemonic.STLLRB or Arm64Mnemonic.STLLRH:
            case Arm64Mnemonic.STLUR or Arm64Mnemonic.STLURB or Arm64Mnemonic.STLURH or Arm64Mnemonic.ST64B or Arm64Mnemonic.GCSSTR or Arm64Mnemonic.GCSSTTR:
            case Arm64Mnemonic.STG or Arm64Mnemonic.ST2G or Arm64Mnemonic.STZG or Arm64Mnemonic.STZ2G or Arm64Mnemonic.STGM or Arm64Mnemonic.STZGM:
            case Arm64Mnemonic.ST1 or Arm64Mnemonic.ST2 or Arm64Mnemonic.ST3 or Arm64Mnemonic.ST4 or Arm64Mnemonic.STL1:
            case Arm64Mnemonic.ST1B or Arm64Mnemonic.ST1H or Arm64Mnemonic.ST1W or Arm64Mnemonic.ST1D or Arm64Mnemonic.ST1Q:
            case Arm64Mnemonic.ST2B or Arm64Mnemonic.ST2H or Arm64Mnemonic.ST2W or Arm64Mnemonic.ST2D or Arm64Mnemonic.ST2Q:
            case Arm64Mnemonic.ST3B or Arm64Mnemonic.ST3H or Arm64Mnemonic.ST3W or Arm64Mnemonic.ST3D or Arm64Mnemonic.ST3Q:
            case Arm64Mnemonic.ST4B or Arm64Mnemonic.ST4H or Arm64Mnemonic.ST4W or Arm64Mnemonic.ST4D or Arm64Mnemonic.ST4Q:
            case Arm64Mnemonic.STNT1B or Arm64Mnemonic.STNT1H or Arm64Mnemonic.STNT1W or Arm64Mnemonic.STNT1D:
                return Arm64AccessPattern.Store;

            case Arm64Mnemonic.STXR or Arm64Mnemonic.STXRB or Arm64Mnemonic.STXRH or Arm64Mnemonic.STXP:
            case Arm64Mnemonic.STLXR or Arm64Mnemonic.STLXRB or Arm64Mnemonic.STLXRH or Arm64Mnemonic.STLXP:
            case Arm64Mnemonic.STTXR or Arm64Mnemonic.STLTXR:
            case Arm64Mnemonic.ST64BV or Arm64Mnemonic.ST64BV0:
                return Arm64AccessPattern.StoreWithStatus;

            //The names of an operation with all of its orders and sizes are next to each other
            case >= Arm64Mnemonic.LDADD and <= Arm64Mnemonic.LDADDLH:
            case >= Arm64Mnemonic.LDCLR and <= Arm64Mnemonic.LDCLRLH:
            case >= Arm64Mnemonic.LDEOR and <= Arm64Mnemonic.LDEORLH:
            case >= Arm64Mnemonic.LDSET and <= Arm64Mnemonic.LDSETLH:
            case >= Arm64Mnemonic.LDSMAX and <= Arm64Mnemonic.LDSMAXLH:
            case >= Arm64Mnemonic.LDSMIN and <= Arm64Mnemonic.LDSMINLH:
            case >= Arm64Mnemonic.LDUMAX and <= Arm64Mnemonic.LDUMAXLH:
            case >= Arm64Mnemonic.LDUMIN and <= Arm64Mnemonic.LDUMINLH:
            case >= Arm64Mnemonic.SWP and <= Arm64Mnemonic.SWPLH:
            case >= Arm64Mnemonic.RCWCLR and <= Arm64Mnemonic.RCWCLRL:
            case >= Arm64Mnemonic.RCWSET and <= Arm64Mnemonic.RCWSETL:
            case >= Arm64Mnemonic.RCWSWP and <= Arm64Mnemonic.RCWSWPL:
            case >= Arm64Mnemonic.RCWSCLR and <= Arm64Mnemonic.RCWSCLRL:
            case >= Arm64Mnemonic.RCWSSET and <= Arm64Mnemonic.RCWSSETL:
            case >= Arm64Mnemonic.RCWSSWP and <= Arm64Mnemonic.RCWSSWPL:
            case >= Arm64Mnemonic.LDTADD and <= Arm64Mnemonic.LDTADDL:
            case >= Arm64Mnemonic.LDTCLR and <= Arm64Mnemonic.LDTCLRL:
            case >= Arm64Mnemonic.LDTSET and <= Arm64Mnemonic.LDTSETL:
            case >= Arm64Mnemonic.SWPT and <= Arm64Mnemonic.SWPTL:
            //All operations on floating-point numbers
            case >= Arm64Mnemonic.LDBFADD and <= Arm64Mnemonic.LDFMINNML:
                return Arm64AccessPattern.AtomicLoad;

            case >= Arm64Mnemonic.STADD and <= Arm64Mnemonic.STADDLH:
            case >= Arm64Mnemonic.STCLR and <= Arm64Mnemonic.STCLRLH:
            case >= Arm64Mnemonic.STEOR and <= Arm64Mnemonic.STEORLH:
            case >= Arm64Mnemonic.STSET and <= Arm64Mnemonic.STSETLH:
            case >= Arm64Mnemonic.STSMAX and <= Arm64Mnemonic.STSMAXLH:
            case >= Arm64Mnemonic.STSMIN and <= Arm64Mnemonic.STSMINLH:
            case >= Arm64Mnemonic.STUMAX and <= Arm64Mnemonic.STUMAXLH:
            case >= Arm64Mnemonic.STUMIN and <= Arm64Mnemonic.STUMINLH:
            case Arm64Mnemonic.STTADD or Arm64Mnemonic.STTADDL or Arm64Mnemonic.STTCLR or Arm64Mnemonic.STTCLRL or Arm64Mnemonic.STTSET or Arm64Mnemonic.STTSETL:
            case >= Arm64Mnemonic.STBFADD and <= Arm64Mnemonic.STFMINNML:
                return Arm64AccessPattern.AtomicStore;

            case >= Arm64Mnemonic.CAS and <= Arm64Mnemonic.CASLH:
            case >= Arm64Mnemonic.RCWCAS and <= Arm64Mnemonic.RCWCASL:
            case >= Arm64Mnemonic.RCWSCAS and <= Arm64Mnemonic.RCWSCASL:
            case Arm64Mnemonic.CAST or Arm64Mnemonic.CASAT or Arm64Mnemonic.CASLT or Arm64Mnemonic.CASALT:
                return Arm64AccessPattern.CompareAndSwap;

            case >= Arm64Mnemonic.CASP and <= Arm64Mnemonic.CASPL:
            case Arm64Mnemonic.CASPT or Arm64Mnemonic.CASPAT or Arm64Mnemonic.CASPLT or Arm64Mnemonic.CASPALT:
            case >= Arm64Mnemonic.LDCLRP and <= Arm64Mnemonic.LDCLRPL:
            case >= Arm64Mnemonic.LDSETP and <= Arm64Mnemonic.LDSETPL:
            case >= Arm64Mnemonic.SWPP and <= Arm64Mnemonic.SWPPL:
            case >= Arm64Mnemonic.RCWCASP and <= Arm64Mnemonic.RCWCASPL:
            case >= Arm64Mnemonic.RCWCLRP and <= Arm64Mnemonic.RCWCLRPL:
            case >= Arm64Mnemonic.RCWSETP and <= Arm64Mnemonic.RCWSETPL:
            case >= Arm64Mnemonic.RCWSWPP and <= Arm64Mnemonic.RCWSWPPL:
            case >= Arm64Mnemonic.RCWSCASP and <= Arm64Mnemonic.RCWSCASPL:
            case >= Arm64Mnemonic.RCWSCLRP and <= Arm64Mnemonic.RCWSCLRPL:
            case >= Arm64Mnemonic.RCWSSETP and <= Arm64Mnemonic.RCWSSETPL:
            case >= Arm64Mnemonic.RCWSSWPP and <= Arm64Mnemonic.RCWSSWPPL:
                return Arm64AccessPattern.AtomicPair;

            default:
                return Arm64AccessPattern.WritesFirst;
        }
    }
}
