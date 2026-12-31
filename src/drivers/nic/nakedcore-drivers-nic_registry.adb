------------------------------------------------------------------------------
--  NakedCore PCI NIC Driver Registry & Auto-Selector (Implementation)      --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedCore.Drivers.NIC_Registry
  with SPARK_Mode => On
is
   use type Word_16;

   Vendor_Intel    : constant Word_16 := 16#8086#;
   Vendor_Realtek  : constant Word_16 := 16#10EC#;
   Vendor_VirtIO   : constant Word_16 := 16#1AF4#;
   Vendor_Amazon   : constant Word_16 := 16#1D0F#;
   Vendor_Mellanox : constant Word_16 := 16#15B3#;

   No_Match : constant NIC_Match :=
     (Kind          => Driver_None,
      Priority      => Natural'Last,
      Max_HW_Queues => 1,
      Implemented   => False);

   function Lookup_NIC
     (Vendor_ID : Word_16;
      Device_ID : Word_16) return NIC_Match
   is
   begin
      if Vendor_ID = Vendor_Intel then
         case Device_ID is
            --  Intel ixgbe (10GbE, multi-queue RSS) — future driver
            when 16#10FB# | 16#1528# | 16#1563# | 16#15D1# | 16#15AA# =>
               return (Kind => Driver_Intel_Ixgbe, Priority => 10,
                       Max_HW_Queues => 64, Implemented => False);

            --  Intel i40e (10G/40GbE, multi-queue RSS) — future driver
            when 16#1572# | 16#1583# | 16#158B# | 16#37D0# | 16#37D2# =>
               return (Kind => Driver_Intel_I40e, Priority => 20,
                       Max_HW_Queues => 64, Implemented => False);

            --  Intel igc (I225-V / I226-V, 2.5GbE) — future driver
            when 16#125B# | 16#125C# | 16#15F2# | 16#15F3# =>
               return (Kind => Driver_Intel_Igc, Priority => 30,
                       Max_HW_Queues => 4, Implemented => False);

            --  Intel igb (I210 / I211 / I350, 1GbE multi-queue) — future driver
            when 16#1521# | 16#1533# | 16#1539# | 16#157B# =>
               return (Kind => Driver_Intel_Igb, Priority => 40,
                       Max_HW_Queues => 8, Implemented => False);

            --  Intel e1000 / e1000e (8254x, 82574L, Dell I219-LM) — implemented
            when 16#0D4E# | 16#100E# | 16#100F# | 16#1004# | 16#10D3# =>
               return (Kind => Driver_Intel_E1000, Priority => 50,
                       Max_HW_Queues => 1, Implemented => True);

            when others =>
               return No_Match;
         end case;

      elsif Vendor_ID = Vendor_Realtek then
         case Device_ID is
            --  Realtek r8168 / r8169 / r8125 (1G / 2.5GbE) — future driver
            when 16#8161# | 16#8168# | 16#8169# | 16#8125# =>
               return (Kind => Driver_Realtek_R8169, Priority => 60,
                       Max_HW_Queues => 1, Implemented => False);
            when others =>
               return No_Match;
         end case;

      elsif Vendor_ID = Vendor_VirtIO then
         case Device_ID is
            --  VirtIO-Net (legacy 0x1000 & modern 0x1041) — implemented
            when 16#1000# | 16#1041# =>
               return (Kind => Driver_VirtIO_Net, Priority => 70,
                       Max_HW_Queues => 1, Implemented => True);
            when others =>
               return No_Match;
         end case;

      elsif Vendor_ID = Vendor_Amazon then
         case Device_ID is
            --  AWS ENA (Nitro / EC2) — future driver
            when 16#EC20# | 16#EC21# =>
               return (Kind => Driver_AWS_ENA, Priority => 80,
                       Max_HW_Queues => 32, Implemented => False);
            when others =>
               return No_Match;
         end case;

      elsif Vendor_ID = Vendor_Mellanox then
         case Device_ID is
            --  Mellanox/NVIDIA ConnectX-4/5/6 (mlx5) — future driver
            when 16#1013# | 16#1015# | 16#1017# | 16#1019# | 16#101B# =>
               return (Kind => Driver_Mellanox_Mlx5, Priority => 90,
                       Max_HW_Queues => 64, Implemented => False);
            when others =>
               return No_Match;
         end case;
      end if;

      return No_Match;
   end Lookup_NIC;

   function Driver_Name (Kind : NIC_Driver_Kind) return String is
   begin
      case Kind is
         when Driver_None          => return "none";
         when Driver_Intel_Ixgbe   => return "intel-ixgbe";
         when Driver_Intel_I40e    => return "intel-i40e";
         when Driver_Intel_Igc     => return "intel-igc";
         when Driver_Intel_Igb     => return "intel-igb";
         when Driver_Intel_E1000   => return "intel-e1000";
         when Driver_Realtek_R8169 => return "realtek-r8169";
         when Driver_VirtIO_Net    => return "virtio-net";
         when Driver_AWS_ENA       => return "aws-ena";
         when Driver_Mellanox_Mlx5 => return "mellanox-mlx5";
      end case;
   end Driver_Name;

   procedure Select_Best_NIC
     (Candidates : NIC_Candidate_Array;
      Selected   : out Natural;
      Match      : out NIC_Match;
      Found      : out Boolean)
   is
      Best_Impl_Idx   : Natural   := 0;
      Best_Impl_Match : NIC_Match := No_Match;
      Best_Impl_Up    : Boolean   := False;

      Best_Unimpl_Match : NIC_Match := No_Match;
   begin
      Selected := 0;
      Match    := No_Match;
      Found    := False;

      for I in Candidates'Range loop
         pragma Loop_Invariant
           (if Best_Impl_Idx > 0
            then Best_Impl_Idx >= 1
                 and then Best_Impl_Idx <= Candidates'Length
                 and then Best_Impl_Match.Implemented
                 and then Best_Impl_Match.Kind /= Driver_None);

         declare
            M    : constant NIC_Match :=
              Lookup_NIC (Candidates (I).Vendor_ID, Candidates (I).Device_ID);
            Is_U : constant Boolean := Candidates (I).Link_Up;
         begin
            if M.Kind /= Driver_None then
               if M.Implemented then
                  if Best_Impl_Idx = 0
                    or else (Is_U and not Best_Impl_Up)
                    or else (Is_U = Best_Impl_Up
                             and then M.Priority < Best_Impl_Match.Priority)
                  then
                     Best_Impl_Idx   := I;
                     Best_Impl_Match := M;
                     Best_Impl_Up    := Is_U;
                  end if;
               else
                  if Best_Unimpl_Match.Kind = Driver_None
                    or else M.Priority < Best_Unimpl_Match.Priority
                  then
                     Best_Unimpl_Match := M;
                  end if;
               end if;
            end if;
         end;
      end loop;

      if Best_Impl_Idx > 0 then
         Selected := Best_Impl_Idx;
         Match    := Best_Impl_Match;
         Found    := True;
      else
         Selected := 0;
         Match    := Best_Unimpl_Match;
         Found    := False;
      end if;
   end Select_Best_NIC;

end NakedCore.Drivers.NIC_Registry;
