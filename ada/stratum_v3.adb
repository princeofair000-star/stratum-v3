package body Stratum_V3 with SPARK_Mode is

   function Next (S : State; E : Event) return State is
   begin
      if S = Closed or E = Close or E = Timeout then
         return Closed;
      end if;
      case S is
         when Init =>
            if E = Hello then return Handshake; else return Init; end if;
         when Handshake =>
            if E = Hello_Ack then return Authorized;
            else return Handshake; end if;
         when Authorized =>
            if E = Job_Accept then return Mining;
            else return Authorized; end if;
         when Mining =>
            return Mining;
         when Closed =>
            return Closed;
      end case;
   end Next;

   function Share_Admitted (S : State; Epoch, Current : Natural;
                            Seen : Boolean) return Boolean is
   begin
      return S = Mining and Epoch = Current and not Seen;
   end Share_Admitted;

   procedure Duplicate_Never_Admitted (S : State; E : Natural) is
   begin
      pragma Assert (not Share_Admitted (S, E, E, True));
   end Duplicate_Never_Admitted;

   procedure Stale_Never_Admitted (S : State; Epoch, Current : Natural) is
   begin
      pragma Assert (not Share_Admitted (S, Epoch, Current, False));
   end Stale_Never_Admitted;

   function Proof_Hashes (Peaks, Height : Natural) return Natural is
   begin
      return Peaks + Height;
   end Proof_Hashes;

   function Release_Allowed (Sig_Ok, Payout_Ok : Boolean)
                             return Boolean is
   begin
      return Sig_Ok and Payout_Ok;
   end Release_Allowed;

   procedure Bad_Sig_Blocks (P : Boolean) is
   begin
      pragma Assert (not Release_Allowed (False, P));
   end Bad_Sig_Blocks;

   procedure Bad_Payout_Blocks (S : Boolean) is
   begin
      pragma Assert (not Release_Allowed (S, False));
   end Bad_Payout_Blocks;

   function Vardiff_Admitted (Factor_Quarters : Integer) return Boolean is
   begin
      return Factor_Quarters >= 1 and Factor_Quarters <= 16;
   end Vardiff_Admitted;

   function Classify_Receipt (Elapsed_Ms, Bound_Ms : Natural)
                              return Receipt_Status is
   begin
      if Elapsed_Ms <= Bound_Ms then
         return Timely;
      else
         return Omission_Evidence;
      end if;
   end Classify_Receipt;
end Stratum_V3;
