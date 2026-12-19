-- Stratum V3 sandbox state machine contracts. Bubble only.
package Stratum_V3 with SPARK_Mode is

   type State is (Init, Handshake, Authorized, Mining, Closed);
   type Event is (Hello, Hello_Ack, Job_Accept, Share, Receipt,
                  Epoch_Roll, Close, Timeout);

   --  Legal transitions only; Closed is absorbing except Init restart
   --  is NOT permitted in-session (new connection required).
   function Next (S : State; E : Event) return State
     with Post =>
       (if S = Closed then Next'Result = Closed)
       and (if E = Close or E = Timeout then Next'Result = Closed)
       and (if S = Init and E = Hello then Next'Result = Handshake)
       and (if S = Handshake and E = Hello_Ack
            then Next'Result = Authorized)
       and (if S = Authorized and E = Job_Accept
            then Next'Result = Mining)
       and (if S = Mining and (E = Share or E = Receipt
                               or E = Epoch_Roll or E = Job_Accept)
            then Next'Result = Mining)
       and (if S = Init and E /= Hello and E /= Close and E /= Timeout
            then Next'Result = Init);

   --  Share admission: current epoch, unseen key, mining state.
   --  Duplicate and stale shares are never admitted.
   function Share_Admitted (S : State; Epoch, Current : Natural;
                            Seen : Boolean) return Boolean
     with Post => Share_Admitted'Result
                    = (S = Mining and Epoch = Current and not Seen);

   procedure Duplicate_Never_Admitted (S : State; E : Natural)
     with Post => not Share_Admitted (S, E, E, True);

   procedure Stale_Never_Admitted (S : State; Epoch, Current : Natural)
     with Pre  => Epoch /= Current,
          Post => not Share_Admitted (S, Epoch, Current, False);

   --  Receipt proof bound: MMR peaks <= log2(shares)+1, modeled as
   --  Peaks <= 64 for any share count representable in 64 bits, and
   --  proof hashes = peaks + height <= 128.
   function Proof_Hashes (Peaks, Height : Natural) return Natural
     with Pre  => Peaks <= 64 and Height <= 64,
          Post => Proof_Hashes'Result = Peaks + Height
                  and Proof_Hashes'Result <= 128;

   --  Verify-before-release: release only if signature and payout
   --  commitment both verify.  Either failure blocks release.
   function Release_Allowed (Sig_Ok, Payout_Ok : Boolean) return Boolean
     with Post => Release_Allowed'Result = (Sig_Ok and Payout_Ok);

   procedure Bad_Sig_Blocks (P : Boolean)
     with Post => not Release_Allowed (False, P);

   procedure Bad_Payout_Blocks (S : Boolean)
     with Post => not Release_Allowed (S, False);

   --  Vardiff transparency: difficulty change bounded per step,
   --  factor in [1/4, 4] modeled in quarter units 1..16.
   function Vardiff_Admitted (Factor_Quarters : Integer) return Boolean
     with Post => Vardiff_Admitted'Result
                    = (Factor_Quarters >= 1 and Factor_Quarters <= 16);

   --  Anti-withholding timeliness: receipt must arrive within bound;
   --  expiry is evidence of omission, never proof of malice.
   type Receipt_Status is (Timely, Omission_Evidence);
   function Classify_Receipt (Elapsed_Ms, Bound_Ms : Natural)
                              return Receipt_Status
     with Pre  => Bound_Ms >= 1,
          Post => (if Elapsed_Ms <= Bound_Ms
                   then Classify_Receipt'Result = Timely)
                  and (if Elapsed_Ms > Bound_Ms
                       then Classify_Receipt'Result
                              = Omission_Evidence);
end Stratum_V3;
